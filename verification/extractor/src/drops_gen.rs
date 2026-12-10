//! Drops taken from rustc (DESIGN.md section 5): every body takes every drop and every await
//! cleanup from rustc's own drop elaboration, which session 1 (drops_table.rs) wrote to the
//! table that COMMONWARE_DROPS2_GEN names. The extractor decides no drop of its own.
//!
//! ```text
//!  rustc (table)                           generated IR
//!  flag f set at built statement i         f := v at the start of the IR block of the built
//!                                          block: a flag is read only by the drop and the
//!                                          yield that end a built block
//!  drop of p, elaborated tree              d q -> drop_glue q         s f v -> f := v
//!                                          f g {A} {B} -> if g then B else A
//!                                          v q {..} -> match on q     c (Box free) -> nothing
//!  the drop path of the yield of an await  each leaf of the trees of the path, with the tests
//!                                          on its way as its guard, minus the awaited future:
//!                                          M.withDrops [leaf, ..] (Future.await fut)
//!  a leaf reads a place that the awaited   the future, made by a coroutine, takes the leaves as
//!  future borrows by &mut                  lent: one function per leaf of the values it holds,
//!                                          which replays the write-backs before its drop
//! ```
//!
//! What a leaf runs is decided as in drops.rs: a part whose type runs no code in the model is
//! left out (drops::runs_code), and so is a future that an await of the body ran to its end
//! (drops::finishes_empty). A local whose opaque type, revealed, has no drop glue drops nothing.

use crate::{
    cx::Cx,
    drops2::{Step, Table},
    ir::*,
};
use rustc_abi::{FieldIdx, VariantIdx};
use rustc_hir::def_id::DefId;
use rustc_middle::{
    mir::{BinOp, Local, Operand, Place, PlaceElem, Rvalue, UnOp},
    ty::{self, Ty},
};
use std::collections::{BTreeMap, BTreeSet};

/// True when the future of the coroutine def takes lent: it is generated in this crate and
/// borrows a value by &mut. Its lent is a list of cleanups. A coroutine of another crate takes
/// none from here, so a lent site whose future it makes is refused (plan).
pub fn takes_lent<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId, args: ty::GenericArgs<'tcx>) -> bool {
    def.is_local() && !crate::drops::coroutine_borrows(cx, def, args).is_empty()
}

/// The coroutine of the future that the local function def returns: the hidden type of its
/// impl Future result, as type checking knows it. It needs no MIR, so it serves functions
/// whose body is not generated as well (stubgen.rs).
pub fn future_coroutine<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
) -> Option<(DefId, ty::GenericArgs<'tcx>)> {
    let tcx = cx.tcx;
    if !def.is_local()
        || !matches!(
            tcx.def_kind(def),
            rustc_hir::def::DefKind::Fn | rustc_hir::def::DefKind::AssocFn
        )
    {
        return None;
    }
    let sig = tcx.instantiate_bound_regions_with_erased(
        tcx.fn_sig(def).instantiate_identity().skip_normalization(),
    );
    let ty::Alias(_, alias) = sig.output().kind() else {
        return None;
    };
    let ty::AliasTyKind::Opaque { def_id } = alias.kind else {
        return None;
    };
    let local = def_id.as_local()?;
    // type_of would run the borrow check of the owner, which steals the MIR that extraction
    // reads. Type checking alone knows the hidden type.
    let hidden = tcx
        .typeck(tcx.parent(def_id).expect_local())
        .hidden_types
        .get(&local)?;
    match hidden
        .ty
        .instantiate(tcx, alias.args)
        .skip_normalization()
        .kind()
    {
        ty::Coroutine(c, args) => Some((*c, *args)),
        _ => None,
    }
}

/// The parameter lent of a function whose body is not generated and whose future is a
/// coroutine that takes lent, as the Lean binder of its declaration: the declaration takes
/// what a generated one would.
pub fn stub_lent_param<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    span: rustc_span::Span,
) -> Res<Option<String>> {
    let Some((c, args)) = future_coroutine(cx, def).filter(|(c, a)| takes_lent(cx, *c, *a)) else {
        return Ok(None);
    };
    let mut tys = Vec::new();
    for t in crate::drops::coroutine_borrows(cx, c, args) {
        tys.push(cx.ty(t, span)?);
    }
    Ok(Some(format!(" (lent : {} := [])", lent_ty(&tys))))
}

/// True when the local function def takes the drops of its caller as lent (ir.rs LentParam):
/// a generated fn or method whose body unwind_edges selects, that the targets key sync_lent
/// names, whose result is no future, and whose &mut parameters all come back after its result.
/// Each unwind edge of its body runs the lent on those parameters as the body left them, so a
/// caller whose unwind edge drops a value the call writes back hands the callee those drops
/// (Gen::sync_lent_site). The rule reads the signature and the targets file only: the
/// definition and every call site agree. The key keeps the bodies that take lent to those a
/// caller hands drops: each call of such a body that writes back what it borrows must hand the
/// drops on or leave the value as it was (written_check).
///
/// ```text
///  fn put(s: &mut S, ..)      put (s : S) .. (lent : List (S -> M Unit) := [])
///  let mut s; put(&mut s)     put s .. (lent := [fun s' => drop s'])   no drop of s after it
/// ```
pub fn takes_sync_lent<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId) -> Res<bool> {
    Ok(sync_lent_refusal(cx, def)?.is_none())
}

/// Trait methods whose class field takes the drops of its caller's unwind edge as lent, each
/// with the class that declares the field. A call of one whose unwind edge drops a value the
/// call borrows by &mut hands those drops to the method (Gen::sync_lent_site), at any Self:
/// every instance runs them at each of its panics on the value as Rust has it there. A hand
/// instance does so by its model, an impl of this crate by its body (takes_sync_lent), and its
/// instance field passes them on (lent_field).
///
/// ~~~text
///  it.next()    edge drops it    Iterator.next it (lent := [fun it' => drop_glue it'])
/// ~~~
pub const LENT_METHODS: &[(&str, &str)] = &[
    (
        "core::iter::traits::iterator::Iterator::next",
        "Std/Iter.lean, class Iterator, field next: an adapter hands lent to the iterator it wraps and runs it around its closures",
    ),
    (
        "core::iter::traits::double_ended::DoubleEndedIterator::next_back",
        "Std/Iter.lean, class DoubleEndedIterator, field next_back, as next",
    ),
];

/// Functions of dependencies whose model takes a callable with state (a variant 'lend) and the
/// drops of its caller's unwind edge as lent, each a function of the callable. The model hands
/// them to the callable after the callable's own drop, and the callable runs them where it
/// panics, on its state there (Std/FnState.lean FnSt.run). A call whose unwind edge drops what
/// the callable borrows hands those drops to the model (Gen::sync_lent_site). Each row names the
/// parameter that is the callable and the model that shows it.
///
/// ~~~text
///  self.key.with(|c| self.part.take())    edge drops self
///  LocalKey.with'lend k (FnSt.mkLent1 ..) (lent := [fun f => drop (self with part := f.state)])
/// ~~~
pub const LENT_MODELS: &[(&str, usize, &str)] = &[(
    "std::thread::local::LocalKey::with",
    1,
    "Std/ThreadLocal.lean with'lend: f is called once by value (thread/local.rs 430-438), so where it panics its own drop runs, then the caller's",
)];

/// The callable parameter of def when it is on LENT_MODELS.
pub fn lent_model(cx: &Cx<'_, '_>, def: DefId) -> Option<usize> {
    let path = crate::names::rust_path(&crate::names::path(cx.tcx, def).ok()?);
    LENT_MODELS
        .iter()
        .find(|(p, _, _)| *p == path)
        .map(|(_, k, _)| *k)
}

/// The row of LENT_METHODS of the trait method def, or of the trait method that the impl
/// method def implements.
pub fn lent_method(cx: &Cx<'_, '_>, def: DefId) -> Option<&'static str> {
    let tcx = cx.tcx;
    let method = if tcx.trait_of_assoc(def).is_some() {
        def
    } else {
        tcx.opt_associated_item(def)?.trait_item_def_id()?
    };
    let path = crate::names::rust_path(&crate::names::path(tcx, method).ok()?);
    LENT_METHODS
        .iter()
        .find(|(p, _)| *p == path)
        .map(|(p, _)| *p)
}

/// The value of the instance field of an impl method whose trait method is on LENT_METHODS:
/// the field takes the drops of the caller as lent, so the method takes them too (lent comes
/// last among its parameters) and the field passes them on. A method that cannot take them
/// would drop them unrun: refused at the method.
///
/// ~~~text
///  next := fun a0 lent => Bounded.Iterator.next a0 lent
/// ~~~
pub fn lent_field<'tcx>(cx: &Cx<'_, 'tcx>, method: DefId, value: String) -> Res<String> {
    let Some(row) = lent_method(cx, method) else {
        return Ok(value);
    };
    if let Some(why) = sync_lent_refusal(cx, method)? {
        return cx.err(cx.tcx.def_span(method), format!("this impl of {row}, whose class field takes the drops of the caller's unwind edge as lent (LENT_METHODS), cannot run them: {why}"));
    }
    // Lean fills the default of lent when it elaborates a term that is not applied, so the
    // field applies the method by its name.
    if value.contains(' ') {
        return cx.err(cx.tcx.def_span(method), format!("this impl of {row}, whose class field takes the drops of the caller's unwind edge as lent (LENT_METHODS), is no plain name here ({value}), and the field must apply it to lent"));
    }
    let n = cx
        .tcx
        .fn_sig(method)
        .skip_binder()
        .skip_binder()
        .inputs()
        .len();
    let args: Vec<String> = (0..n).map(|i| format!(" a{i}")).collect();
    let args = args.concat();
    Ok(format!("fun{args} lent => {value}{args} lent"))
}

/// The value of an uninterpreted instance field: Commonware.Std.Opaque.pick of tag, applied to
/// the arguments and lent when the field's method is on LENT_METHODS (Lean fills the default of
/// lent when it elaborates a term that is not applied).
pub fn opaque_field(cx: &Cx<'_, '_>, trait_id: DefId, field: &str, tag: &str) -> String {
    let tcx = cx.tcx;
    let pick = format!("Commonware.Std.Opaque.pick {tag:?}");
    let method = tcx
        .associated_items(trait_id)
        .in_definition_order()
        .find(|a| a.is_fn() && crate::names::ident(a.name().as_str()) == field);
    match method.filter(|m| lent_method(cx, m.def_id).is_some()) {
        Some(m) => {
            // The pick is a function of the arguments and lent, which its type says.
            let n = tcx
                .fn_sig(m.def_id)
                .skip_binder()
                .skip_binder()
                .inputs()
                .len();
            let args: String = (0..n).map(|i| format!(" a{i}")).collect();
            let ty = vec!["_"; n + 2].join(" → ");
            format!("fun{args} lent => ({pick} : {ty}){args} lent")
        }
        None => pick,
    }
}

/// Why def takes no lent (takes_sync_lent), or none when it does.
fn sync_lent_refusal<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId) -> Res<Option<&'static str>> {
    use rustc_hir::def::DefKind;
    let tcx = cx.tcx;
    if !def.is_local() {
        return Ok(Some("it is defined in another crate"));
    }
    if !matches!(tcx.def_kind(def), DefKind::Fn | DefKind::AssocFn) {
        return Ok(Some("it is no function item"));
    }
    // A call through a trait goes to the field of its class, which takes no lent: the impl
    // rustc resolves it to may (Gen::sync_lent_site).
    if tcx.trait_of_assoc(def).is_some() {
        return Ok(Some("it is a method of a trait"));
    }
    if !cx.is_generated(def)? {
        return Ok(Some("its body is not generated"));
    }
    if !selected(cx, def) {
        return Ok(Some("unwind_edges does not select its body"));
    }
    // An impl of a method on LENT_METHODS takes lent: its instance field passes it on.
    let named = crate::names::path(tcx, def)
        .is_ok_and(|p| crate::config::any_glob(&cx.cfg.sync_lent, &crate::names::rust_path(&p)))
        || lent_method(cx, def).is_some();
    if !named {
        return Ok(Some("the targets key sync_lent does not name it"));
    }
    if crate::drops::returned_coroutine(cx, def).is_some() || future_coroutine(cx, def).is_some() {
        return Ok(Some("its result is a future"));
    }
    // A borrow that the result keeps, a task context, and a callable change what comes back
    // after the result (captures.rs returned_muts, fnstate.rs). The callable with state of a
    // root comes back after the result with the state its calls left, as a &mut parameter
    // does, and lent takes it (captures.rs root_lend_param).
    if crate::captures::kept_borrows(tcx, def).iter().any(|k| *k) {
        return Ok(Some("its result keeps a borrow"));
    }
    let threaded = crate::captures::root_lend_param(cx, def)?;
    let sig = tcx.fn_sig(def).skip_binder().skip_binder();
    let mut muts = 0;
    for (i, t) in sig.inputs().iter().enumerate() {
        if threaded == Some(i) {
            muts += 1;
            continue;
        }
        if crate::captures::callable_param(tcx, def, *t) || crate::poll::is_context(tcx, *t) {
            return Ok(Some("it takes a callable or a task context"));
        }
        if let Some(p) = crate::types::mut_pointee(*t) {
            if crate::captures::callable_param(tcx, def, p) {
                return Ok(Some("it takes a callable"));
            }
            muts += 1;
        }
    }
    Ok((muts == 0).then_some("it borrows nothing by &mut"))
}

/// True when unwind_edges selects the body of def, or of the function whose closure or
/// coroutine it is.
fn selected(cx: &Cx<'_, '_>, def: DefId) -> bool {
    let root = cx.tcx.typeck_root_def_id(def);
    crate::names::path(cx.tcx, root)
        .is_ok_and(|p| crate::config::any_glob(&cx.cfg.unwind_edges, &crate::names::rust_path(&p)))
}

/// The Lean type of a lent that takes values of the given Lean types: one function per
/// destructor, so the number of entries never depends on the values (Core/DropList.lean,
/// Prog.no_joined_entry: a lender whose write-back runs code replays it in each entry).
pub(crate) fn lent_ty(tys: &[String]) -> String {
    let mut parts: Vec<String> = tys
        .iter()
        .map(|t| {
            if t.contains(' ') && !t.starts_with('(') {
                format!("({t})")
            } else {
                t.clone()
            }
        })
        .collect();
    parts.push("M Unit".to_string());
    format!("List ({})", parts.join(" \u{2192} "))
}

/// A test on the way to a leaf of a drop path: a drop flag has this value, or a place holds one
/// of these variants.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Lit {
    Flag(u32, bool),
    Variant(String, Vec<u32>),
}

/// A leaf of a drop path: the IR place it drops, the place of the table it came from, and the
/// tests on its way that the state at the await does not decide.
#[derive(Clone)]
struct Leaf<'tcx> {
    place: Place<'tcx>,
    lits: Vec<Lit>,
    /// The table place of each variant test, as an IR place.
    tested: Vec<(String, Place<'tcx>)>,
}

/// What a built drop of the IR becomes.
enum DropKind {
    /// The elaborated tree of the built drop, with the place it drops in the table.
    Tree(String, Vec<Step>),
    /// A call of core::mem::drop, which drops what it gets.
    Explicit,
}

struct Gen<'a, 'b, 'tcx> {
    cx: &'a Cx<'b, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    table: Table,
    origin: Vec<crate::drops2::Origin>,
    /// rustc's drop flags, by their local in the elaborated body, as IR locals.
    flags: BTreeMap<u32, Local>,
    /// The IR locals of the flags, back to rustc's.
    flag_of: BTreeMap<Local, u32>,
    /// Futures that an await of the body ran to their end, which owe nothing then.
    awaited: BTreeSet<Local>,
    /// The guarded leaves of each unwind marker, computed in front of it at the end (unwinds).
    pending: Vec<Vec<(Local, Leaf<'tcx>)>>,
    /// The guarded leaves of each call that hands its drops to the callee as lent, by the local
    /// the call writes, computed in front of the call at the end (sync_lent_site).
    site_guards: Vec<(Local, Vec<(Local, Leaf<'tcx>)>)>,
    /// The file that lists every unwind marker (COMMONWARE_UNWIND_REPORT, mark).
    report: Option<String>,
    /// Set when the targets key unwind_edges selects the body (or the function whose closure
    /// or coroutine it is): its unwind edges run their cleanups (unwinds).
    unwind: bool,
    /// The built drop that expand lowers: its place in the table and the IR place that the
    /// borrows pass resolved it to. A refill of a drop and replace lands there (refill_target).
    dropping: Option<(String, Place<'tcx>)>,
}

/// Takes the drops of body from rustc's table (module doc).
pub fn run<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    let tcx = cx.tcx;
    let Ok(dir) = std::env::var("COMMONWARE_DROPS2_GEN") else {
        return cx.err(body.span, "the drops of every body come from rustc's drop elaboration, and COMMONWARE_DROPS2_GEN names no table of rustc's drops");
    };
    let krate = tcx.crate_name(rustc_span::def_id::LOCAL_CRATE).to_string();
    let key = tcx.def_path_str(body.def_id);
    let Some(table) = crate::drops2::table_of(&dir, &krate, &key)? else {
        return cx.err(
            body.span,
            format!("rustc's elaborated drops of {key} are not in the table"),
        );
    };
    if table.blocks > body.blocks.len() || table.locals > body.locals.len() {
        return cx.err(
            body.span,
            format!(
                "the built MIR of {key} has {} blocks and {} locals, the table {} and {}",
                body.blocks.len(),
                body.locals.len(),
                table.blocks,
                table.locals
            ),
        );
    }
    let tenv = ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(body.def_id));
    crate::drops::guards_end_in_a_drop(cx, tenv, body)?;
    crate::drops::error_payloads(cx, tenv, body)?;
    let report = std::env::var("COMMONWARE_UNWIND_REPORT").ok();
    let unwind = selected(cx, body.def_id);
    let mut g = Gen {
        cx,
        tenv,
        table,
        origin: Vec::new(),
        flags: BTreeMap::new(),
        flag_of: BTreeMap::new(),
        awaited: BTreeSet::new(),
        pending: Vec::new(),
        site_guards: Vec::new(),
        report,
        unwind,
        dropping: None,
    };
    g.run(body)
}

impl<'a, 'b, 'tcx> Gen<'a, 'b, 'tcx> {
    fn err<T>(&self, span: rustc_span::Span, msg: impl AsRef<str>) -> Res<T> {
        self.cx
            .err(span, format!("drops from rustc: {}", msg.as_ref()))
    }

    fn run(&mut self, body: &mut Body<'tcx>) -> Res<()> {
        let tcx = self.cx.tcx;
        crate::views::at_awaits(self.cx, body);
        for blk in &body.blocks {
            for s in &blk.stmts {
                let StmtKind::Await { fut, .. } = &s.kind else {
                    continue;
                };
                // The tuple of a select! is the select's (select.rs): it drops the tuple as its
                // polls left it, so the frame drops it nowhere.
                if fut.projection.is_empty()
                    && (body.selects.contains_key(&fut.local)
                        || crate::drops::finishes_empty(
                            self.cx,
                            self.tenv,
                            body.place_ty(tcx, *fut).ty,
                        )?)
                {
                    self.awaited.insert(fut.local);
                }
            }
        }
        self.origin = self.ends(body)?;
        let reach: BTreeSet<usize> = crate::cfg::rpo(body).into_iter().collect();
        self.lost_sets(body, &reach)?;
        body.lent = self.lent_param(body)?;
        self.unwinds(body, &reach)?;
        self.sets_and_drops(body, &reach)?;
        self.awaits(body)?;
        self.unwind_guards(body)?;
        self.shadows(body)?;
        self.prune(body);
        if body.resume.is_some() {
            let mut entry = Vec::new();
            for c in body.caps.clone() {
                let p = Place::from(c);
                if !self.quiet(body, &p)? {
                    crate::drops::refuse(self.cx, self.tenv, body, &[p], body.span)?;
                    entry.push(p);
                }
            }
            body.entry_drops = Some(entry);
        }
        Ok(())
    }

    /// The built MIR of a body whose earlier attempt failed after rustc's analysis stole
    /// mir_built: the copy that extract.rs process_in kept for the later attempts.
    fn kept_built(&self, body: &Body<'tcx>) -> Res<rustc_middle::mir::Body<'tcx>> {
        match self.cx.failed_mir.borrow().get(&body.def_id) {
            Some(mir) => Ok(mir.clone()),
            None => self.err(body.span, "mir_built was stolen before the drops"),
        }
    }

    /// The IR block that holds the end of each built block: the block itself, or, when the erase
    /// pass split it around an erased region, the last block of the chain it made, which keeps
    /// the terminator and its span. A block that a split made belongs to the built block that
    /// its single predecessors lead back to. The end of built block b gets origin (b, 0, None),
    /// the other blocks of its chain (b, 0, Some(0)), and new code that leads back to no single
    /// built block none.
    ///
    /// ```text
    ///  built bb5: s1 s2 erased s3 drop(x)     IR bb5: s1 s2 -> bb40 (bypass) -> bb41: s3 drop(x)
    ///                                         the end of built bb5 is bb41
    /// ```
    fn ends(&self, body: &Body<'tcx>) -> Res<Vec<crate::drops2::Origin>> {
        let n = body.blocks.len();
        let built_n = self.table.blocks;
        let local = body.def_id.as_local().ok_or("a body of another crate")?;
        let steal = self.cx.tcx.mir_built(local);
        let guard;
        let kept;
        let built: &rustc_middle::mir::Body<'tcx> = if steal.is_stolen() {
            kept = self.kept_built(body)?;
            &kept
        } else {
            guard = steal.borrow();
            &guard
        };
        let preds = crate::cfg::preds(body);
        let reach: BTreeSet<usize> = crate::cfg::rpo(body).into_iter().collect();
        // A block that a split made leads back to the block it was split from, even when an
        // erased region now bypasses that block (ir.rs split_from).
        let mut chain: Vec<Option<usize>> = vec![None; n];
        for (x, c) in chain.iter_mut().enumerate() {
            let mut cur = x;
            for _ in 0..=n {
                if cur < built_n {
                    *c = Some(cur);
                    break;
                }
                if let Some(from) = body.split_from.get(&cur) {
                    cur = *from;
                    continue;
                }
                match preds[cur][..] {
                    [p] => cur = p,
                    _ => break,
                }
            }
        }
        let mut origin: Vec<crate::drops2::Origin> = vec![None; n];
        for b in 0..built_n {
            let members: Vec<usize> = (0..n).filter(|x| chain[*x] == Some(b)).collect();
            let span = built.basic_blocks[rustc_middle::mir::BasicBlock::from_usize(b)]
                .terminator()
                .source_info
                .span;
            let mut ends: Vec<usize> = members
                .iter()
                .copied()
                .filter(|x| reach.contains(x) && body.blocks[*x].term_span == span)
                .collect();
            // A split right after the drop of a built block leaves the drop in one block and its
            // jump in an empty one with the same span: the drop is the end.
            if ends.len() > 1 {
                let with_drop: Vec<usize> = ends
                    .iter()
                    .copied()
                    .filter(|x| {
                        matches!(
                            body.blocks[*x].stmts.last().map(|s| &s.kind),
                            Some(StmtKind::Drop(_))
                        )
                    })
                    .collect();
                if with_drop.len() == 1 {
                    ends = with_drop;
                } else {
                    ends.retain(|x| {
                        body.blocks[*x]
                            .term
                            .successors()
                            .iter()
                            .all(|t| !members.contains(t))
                    });
                }
            }
            for x in &members {
                origin[*x] = Some((b, 0, Some(0)));
            }
            match ends[..] {
                [] => {}
                [e] => origin[e] = Some((b, 0, None)),
                _ => {
                    return self.err(
                        body.span,
                        format!("built bb{b} ends in {} blocks of the IR", ends.len()),
                    );
                }
            }
        }
        Ok(origin)
    }

    /// The IR local of rustc's drop flag f.
    fn flag(&mut self, body: &mut Body<'tcx>, f: u32) -> Local {
        if let Some(l) = self.flags.get(&f) {
            return *l;
        }
        let l = body.fresh(self.cx.tcx.types.bool);
        self.flags.insert(f, l);
        self.flag_of.insert(l, f);
        l
    }

    fn set(
        &mut self,
        body: &mut Body<'tcx>,
        f: u32,
        v: bool,
        span: rustc_span::Span,
    ) -> Stmt<'tcx> {
        let l = self.flag(body, f);
        Stmt {
            kind: StmtKind::Assign(
                Place::from(l),
                Rv::Model(if v { "true" } else { "false" }, vec![]),
            ),
            span,
        }
    }

    /// rustc's flag and the value a statement of this pass sets it to.
    fn flag_set(&self, s: &Stmt<'tcx>) -> Option<(u32, bool)> {
        match &s.kind {
            StmtKind::Assign(p, Rv::Model(v, args))
                if args.is_empty()
                    && p.projection.is_empty()
                    && (*v == "true" || *v == "false") =>
            {
                self.flag_of.get(&p.local).map(|f| (*f, *v == "true"))
            }
            _ => None,
        }
    }

    fn new_block(&self, body: &mut Body<'tcx>, span: rustc_span::Span) -> usize {
        body.blocks.push(Block {
            stmts: Vec::new(),
            term: Term::Unreachable,
            term_span: span,
        });
        body.blocks.len() - 1
    }

    /// A flag that rustc sets in a built block the IR does not reach, outside the drop path of a
    /// yield, must not be one that a drop reads: the IR would lose the set.
    fn lost_sets(&self, body: &Body<'tcx>, reach: &BTreeSet<usize>) -> Res<()> {
        fn reads(steps: &[Step], out: &mut BTreeSet<u32>) {
            for s in steps {
                match s {
                    Step::Flag(f, a, b) => {
                        out.insert(*f);
                        reads(a, out);
                        reads(b, out);
                    }
                    Step::Variant(_, arms) => arms.iter().for_each(|a| reads(&a.1, out)),
                    _ => {}
                }
            }
        }
        let mut read = BTreeSet::new();
        for (_, steps) in self
            .table
            .drops
            .values()
            .chain(self.table.cleanups.values())
        {
            reads(steps, &mut read);
        }
        // The drop paths of yields and the cleanup chains of unwind edges read their own sets.
        let on_paths: BTreeSet<usize> = self
            .table
            .yields
            .values()
            .chain(self.table.unwinds.values())
            .flatten()
            .copied()
            .collect();
        // The sets of a built block go to the IR block that holds its end (sets_and_drops).
        let reached = |b: usize| {
            reach.iter().any(
                |x| matches!(self.origin.get(*x).copied().flatten(), Some((o, _, None)) if o == b),
            )
        };
        for (b, (before, after)) in &self.table.sets {
            if on_paths.contains(b) {
                continue;
            }
            let sets = before
                .iter()
                .map(|(_, f, _)| *f)
                .chain(after.iter().map(|(f, _)| *f));
            for f in sets {
                if read.contains(&f) && !reached(*b) {
                    return self.err(body.span, format!("built bb{b}, which the IR does not reach, sets rustc's drop flag _{f}, which a drop reads"));
                }
            }
        }
        Ok(())
    }

    /// The IR place of a place of the table. base pairs the place of a built drop with the place
    /// its IR drop names, which the borrows pass may have rewritten: a leaf inside the dropped
    /// place is that IR place with the rest of the leaf. Otherwise the leaf is a local of built
    /// MIR, or a capture as a field of the environment local 1.
    fn place(
        &self,
        body: &Body<'tcx>,
        key: &str,
        base: Option<&(String, Place<'tcx>)>,
        span: rustc_span::Span,
    ) -> Res<Place<'tcx>> {
        let env = body.env.is_some();
        if let Some((b, p)) = base {
            if crate::drops2::within(key, b) && !(env && b == "1") {
                return self.project(body, *p, &key[b.len()..], span);
            }
        }
        let digits: String = key.chars().take_while(|c| c.is_ascii_digit()).collect();
        let Ok(l) = digits.parse::<usize>() else {
            return self.err(span, format!("a bad place {key} in the table"));
        };
        let rest = &key[digits.len()..];
        if l == 1 && env {
            let r = rest.strip_prefix('*').unwrap_or(rest);
            let Some(r) = r.strip_prefix('.') else {
                return self.err(
                    span,
                    format!("the table drops the environment {key} as a whole"),
                );
            };
            let n: String = r.chars().take_while(|c| c.is_ascii_digit()).collect();
            let Some(cap) = n.parse::<usize>().ok().and_then(|i| body.caps.get(i)) else {
                return self.err(
                    span,
                    format!("the table names capture {key}, which the body does not have"),
                );
            };
            return self.project(body, Place::from(*cap), &r[n.len()..], span);
        }
        if l >= self.table.locals {
            return self.err(
                span,
                format!("the table names local {l} of {key}, past the built locals"),
            );
        }
        self.project(body, Place::from(Local::from_usize(l)), rest, span)
    }

    /// The leaves a drop of the table place key stands for: the drop of the whole environment of
    /// a closure or coroutine body is the drop of each capture, in upvar order (none for a body
    /// that captures nothing).
    fn leaf_keys(&self, body: &Body<'tcx>, key: &str) -> Vec<String> {
        if body.env.is_some() && (key == "1" || key == "1*") {
            return (0..body.caps.len()).map(|i| format!("1.{i}")).collect();
        }
        vec![key.to_string()]
    }

    /// root with the projections of the table text rest: * . @ and [l], an index by local l. An
    /// index local must be a local of built MIR that the body writes once: the place then names
    /// the element that the borrow through it named when it was made.
    ///
    /// ```text
    ///  let t = &mut s.blobs[i]; .. t.data = v      table: R 6 3*.3[7]   M .. 6*.4 ..
    ///  through_refs(6*.4) = 3*.3[7].4              IR: (*_3).3[_7].4
    /// ```
    fn project(
        &self,
        body: &Body<'tcx>,
        root: Place<'tcx>,
        rest: &str,
        span: rustc_span::Span,
    ) -> Res<Place<'tcx>> {
        let tcx = self.cx.tcx;
        let mut pty = body.place_ty(tcx, root);
        let mut elems = Vec::new();
        let mut s = rest;
        while let Some(c) = s.chars().next() {
            let n: String = s[1..].chars().take_while(|c| c.is_ascii_digit()).collect();
            let elem = match c {
                '*' => {
                    s = &s[1..];
                    PlaceElem::Deref
                }
                '.' => {
                    let Ok(f) = n.parse::<usize>() else {
                        return self.err(span, format!("a bad field in {rest}"));
                    };
                    let f = FieldIdx::from_usize(f);
                    let fty =
                        rustc_middle::mir::PlaceTy::field_ty(tcx, pty.ty, pty.variant_index, f)
                            .skip_normalization();
                    s = &s[1 + n.len()..];
                    PlaceElem::Field(f, fty)
                }
                '@' => {
                    let Ok(v) = n.parse::<usize>() else {
                        return self.err(span, format!("a bad variant in {rest}"));
                    };
                    s = &s[1 + n.len()..];
                    PlaceElem::Downcast(None, VariantIdx::from_usize(v))
                }
                '[' if s[1 + n.len()..].starts_with(']') => {
                    let Ok(i) = n.parse::<usize>() else {
                        return self.err(span, format!("a bad index in {rest}"));
                    };
                    if i >= self.table.locals {
                        return self.err(span, format!("the table drops a place through an index by _{i}, which is no local of built MIR ({rest})"));
                    }
                    let l = Local::from_usize(i);
                    let writes = body
                        .blocks
                        .iter()
                        .flat_map(|b| b.stmts.iter())
                        .filter(|st| crate::visit::stmt_defs(st).contains(&l))
                        .count();
                    let arg = (1..=body.arg_count).contains(&i);
                    if writes != usize::from(!arg) {
                        return self.err(span, format!("the table drops a place through an index by _{i}, which the body writes {writes} times, so the place may name another element than the borrow did ({rest})"));
                    }
                    s = &s[2 + n.len()..];
                    PlaceElem::Index(l)
                }
                _ => {
                    return self.err(
                        span,
                        format!(
                            "the table drops a place through an index or a slice pattern ({rest})"
                        ),
                    );
                }
            };
            pty = pty.projection_ty(tcx, elem);
            elems.push(elem);
        }
        Ok(root.project_deeper(&elems, tcx))
    }

    /// True when the drop of p runs nothing the model observes (module doc).
    fn quiet(&self, body: &Body<'tcx>, p: &Place<'tcx>) -> Res<bool> {
        let ty = body.place_ty(self.cx.tcx, *p).ty;
        if !crate::drops::runs_code(self.cx, self.tenv, ty, 0)? {
            return Ok(true);
        }
        if p.projection.is_empty() && self.awaited.contains(&p.local) {
            return Ok(true);
        }
        Ok(
            p.local.as_usize() < self.table.locals
                && self.table.no_glue.contains(&p.local.as_u32()),
        )
    }

    /// The parameter lent (ir.rs LentParam): a coroutine body that borrows values by &mut takes
    /// their drops as a function of them, and a function that returns such a coroutine takes the
    /// same and passes it on. A function that takes the drops of its caller (takes_sync_lent)
    /// takes them as a function of its &mut parameters and its callable with state. The function
    /// of a callable with state takes them as a function of its state (fnstate.rs
    /// closure_takes_lent).
    fn lent_param(&self, body: &Body<'tcx>) -> Res<Option<LentParam>> {
        use rustc_middle::mir::AggregateKind;
        let cx = self.cx;
        let of_caps = |caps: Vec<Local>| -> Res<Option<LentParam>> {
            if caps.is_empty() {
                return Ok(None);
            }
            let mut tys = Vec::new();
            for c in &caps {
                // A callable with state is an FnSt (fnstate.rs callee).
                let t = match &body.locals[c.as_usize()].lean_ty {
                    Some(t) if body.lend_param == Some(*c) => t.clone(),
                    _ => cx.ty(body.locals[c.as_usize()].ty, body.span)?,
                };
                tys.push(t);
            }
            Ok(Some(LentParam {
                ty: lent_ty(&tys),
                caps,
            }))
        };
        if body.resume.is_some() {
            return of_caps(crate::captures::returned_muts(cx.tcx, body));
        }
        let Some((c, _)) = crate::drops::returned_coroutine(cx, body.def_id) else {
            if body.env.is_none() && takes_sync_lent(cx, body.def_id)? {
                return of_caps(crate::captures::returned_muts(cx.tcx, body));
            }
            // A closure handed to a callable that takes lent over its &mut arguments takes it as
            // a function of them (fnstate.rs arg_lent).
            if body.env.is_some() && crate::fnstate::closure_takes_arg_lent(body.def_id) {
                return of_caps(crate::captures::returned_muts(cx.tcx, body));
            }
            if let Some(state) = crate::fnstate::state_capture(cx, body)
                .filter(|_| crate::fnstate::closure_takes_lent(body.def_id))
            {
                return of_caps(vec![state]);
            }
            return Ok(None);
        };
        for blk in &body.blocks {
            for s in &blk.stmts {
                let StmtKind::Assign(_, Rv::Mir(Rvalue::Aggregate(kind, _))) = &s.kind else {
                    continue;
                };
                let AggregateKind::Coroutine(found, args) = **kind else {
                    continue;
                };
                if found != c || !takes_lent(cx, c, args) {
                    continue;
                }
                let mut tys = Vec::new();
                for t in crate::drops::coroutine_borrows(cx, c, args) {
                    tys.push(cx.ty(t, s.span)?);
                }
                return Ok(Some(LentParam {
                    ty: lent_ty(&tys),
                    caps: Vec::new(),
                }));
            }
        }
        Ok(None)
    }

    /// rustc's flag sets at the start of each IR block, those after the terminator of a built
    /// block at its end, and each built drop as its elaborated tree.
    fn sets_and_drops(&mut self, body: &mut Body<'tcx>, reach: &BTreeSet<usize>) -> Res<()> {
        let n = body.blocks.len();
        let mut drops: Vec<(usize, DropKind)> = Vec::new();
        // The drop paths of yields run at their awaits (awaits).
        let on_paths: BTreeSet<usize> = self.table.yields.values().flatten().copied().collect();
        for x in 0..n {
            let holds_drop = body.blocks[x]
                .stmts
                .iter()
                .any(|s| matches!(s.kind, StmtKind::Drop(_)));
            // A block the IR does not reach runs nothing, such as the branch on the result of a
            // poll that the await pass replaced. A drop there must be one that rustc removed.
            if !reach.contains(&x) {
                if let Some((b, _, _)) = self.origin[x].filter(|o| !on_paths.contains(&o.0)) {
                    if let (true, Some((pb, steps))) = (holds_drop, self.table.drops.get(&b)) {
                        let p = body.blocks[x]
                            .stmts
                            .iter()
                            .rev()
                            .find_map(|s| {
                                if let StmtKind::Drop(p) = &s.kind {
                                    Some(*p)
                                } else {
                                    None
                                }
                            })
                            .expect("a drop");
                        if self.effectful(
                            body,
                            steps,
                            &(pb.clone(), p),
                            body.blocks[x].term_span,
                        )? {
                            return self.err(body.blocks[x].term_span, format!("rustc drops a value at the end of built bb{b}, which the IR does not reach"));
                        }
                    }
                }
                continue;
            }
            let Some((b, from, to)) = self.origin[x] else {
                if holds_drop && reach.contains(&x) {
                    return self.err(
                        body.blocks[x].term_span,
                        format!("bb{x} of the IR holds a drop and no part of a built block"),
                    );
                }
                continue;
            };
            // Every flag set of a built block goes to the start of the IR block that holds its
            // end: flags are read only there and later, and the erase pass may split a built
            // block around an erased region, whose code reads none.
            let _ = from;
            let at_end = to.is_none();
            let (before, after) = if at_end {
                self.table.sets.get(&b).cloned().unwrap_or_default()
            } else {
                Default::default()
            };
            let span = body.blocks[x]
                .stmts
                .first()
                .map(|s| s.span)
                .unwrap_or(body.blocks[x].term_span);
            let mut pre = Vec::new();
            for (_, f, v) in before {
                pre.push(self.set(body, f, v, span));
            }
            let kind = match (
                at_end,
                self.table.drops.get(&b),
                self.table.explicit.contains_key(&b),
            ) {
                (true, Some((pb, steps)), _) => Some(DropKind::Tree(pb.clone(), steps.clone())),
                (true, None, true) => Some(DropKind::Explicit),
                _ => None,
            };
            let count = body.blocks[x]
                .stmts
                .iter()
                .filter(|s| matches!(s.kind, StmtKind::Drop(_)))
                .count();
            // The drop ends the block, or for a call of core::mem::drop comes before the unit
            // result of the call (peephole.rs explicit_drops). The end of a borrow of
            // UninitSlice::new may follow it: the value dropped was the last that held the
            // region (views.rs). expand moves both after the elaborated drop.
            let view_end = |s: &Stmt<'tcx>| matches!(&s.kind, StmtKind::Assign(_, Rv::Row(_, ops)) if matches!(ops.as_slice(), [Operand::Copy(p)] if p.projection.is_empty() && body.view_ends.contains(&p.local)));
            let last_drop = body.blocks[x].stmts.iter().rev().find(|s| !view_end(s) && !matches!(&s.kind, StmtKind::Assign(_, Rv::Model("Unit.unit", args)) if args.is_empty()));
            match (&kind, count) {
                (Some(_), 1) if matches!(last_drop.map(|s| &s.kind), Some(StmtKind::Drop(_))) => {}
                (Some(_), 0) if !reach.contains(&x) => {}
                // A call of core::mem::drop that stays a call drops through its model.
                (Some(DropKind::Explicit), 0) | (None, 0) => {}
                _ => {
                    let places: Vec<String> = body.blocks[x]
                        .stmts
                        .iter()
                        .filter_map(|s| {
                            if let StmtKind::Drop(p) = &s.kind {
                                Some(format!("{p:?}"))
                            } else {
                                None
                            }
                        })
                        .collect();
                    return self.err(body.blocks[x].term_span, format!("bb{x} of the IR holds {count} drops ({}), and rustc's table {} at the end of built bb{b}", places.join(", "), if kind.is_some() { "one" } else { "none" }));
                }
            }
            let mut stmts = pre;
            stmts.append(&mut body.blocks[x].stmts);
            body.blocks[x].stmts = stmts;
            if at_end {
                for (f, v) in after {
                    let s = self.set(body, f, v, body.blocks[x].term_span);
                    body.blocks[x].stmts.push(s);
                }
            }
            if let (Some(k), 1) = (kind, count) {
                drops.push((x, k));
            }
        }
        for (x, kind) in drops {
            self.expand(body, x, kind)?;
        }
        Ok(())
    }

    /// Replaces the drop of IR block x by what rustc elaborated it to.
    fn expand(&mut self, body: &mut Body<'tcx>, x: usize, kind: DropKind) -> Res<()> {
        let Some(idx) = body.blocks[x]
            .stmts
            .iter()
            .rposition(|s| matches!(s.kind, StmtKind::Drop(_)))
        else {
            return Ok(());
        };
        let tail = body.blocks[x].stmts.split_off(idx + 1);
        let dropped = body.blocks[x].stmts.pop().expect("the drop");
        let StmtKind::Drop(p_ir) = dropped.kind else {
            unreachable!()
        };
        let span = dropped.span;
        let term = std::mem::replace(&mut body.blocks[x].term, Term::Unreachable);
        let mut cur = x;
        // The cleanup chain of the unwind edge of the built drop, or of the call of
        // core::mem::drop.
        let chain = self
            .origin
            .get(x)
            .copied()
            .flatten()
            .and_then(|(b, _, _)| self.table.unwinds.get(&b).cloned())
            .filter(|_| self.unwind)
            .unwrap_or_default();
        match kind {
            DropKind::Explicit => {
                if !self.quiet(body, &p_ir)? {
                    let unwind = self.chain_leaves(body, &chain, None, BTreeMap::new(), span)?;
                    self.leaf_drop(body, cur, p_ir, span, unwind, &chain)?;
                }
            }
            DropKind::Tree(pb, steps) => {
                let base = (pb, p_ir);
                let mut known = BTreeMap::new();
                self.dropping = Some(base.clone());
                let lowered =
                    self.lower(body, &steps, &[], &chain, &base, &mut known, &mut cur, span);
                self.dropping = None;
                lowered?;
            }
        }
        body.blocks[cur].stmts.extend(tail);
        body.blocks[cur].term = term;
        Ok(())
    }

    /// The drop of p at the end of block cur, with the leaves that run when it panics and the
    /// cleanup chain they end in.
    fn leaf_drop(
        &mut self,
        body: &mut Body<'tcx>,
        cur: usize,
        p: Place<'tcx>,
        span: rustc_span::Span,
        unwind: Vec<Leaf<'tcx>>,
        chain: &[usize],
    ) -> Res<()> {
        if self.quiet(body, &p)? {
            return Ok(());
        }
        crate::drops::refuse(self.cx, self.tenv, body, &[p], span)?;
        let unit = body.fresh(self.cx.tcx.types.unit);
        body.blocks[cur].stmts.push(Stmt {
            kind: StmtKind::Assign(Place::from(unit), Rv::DropGlue(Operand::Copy(p))),
            span,
        });
        if !unwind.is_empty() || self.runs_lent(body) {
            let i = body.blocks[cur].stmts.len() - 1;
            self.mark(body, cur, i, unwind, chain, span)?;
        }
        Ok(())
    }

    /// What runs when a drop of an elaborated tree panics: the parts of the same drop after it
    /// (keys, then the steps rest in the flag state known), then the cleanup chain of the built
    /// drop. rustc's open drop is a ladder: the unwind edge of each part's drop drops the parts
    /// after it, then leaves through the unwind edge of the whole drop.
    ///
    /// ```text
    ///  d s.0 d s.1      drop(s.0) -> [return: bb7, unwind: bb8]    bb8: drop(s.1), then the chain
    /// ```
    #[allow(clippy::too_many_arguments)]
    fn drop_unwind(
        &self,
        body: &Body<'tcx>,
        keys: &[String],
        rest: &[Step],
        chain: &[usize],
        base: &(String, Place<'tcx>),
        known: &BTreeMap<u32, bool>,
        span: rustc_span::Span,
    ) -> Res<Vec<Leaf<'tcx>>> {
        let mut out = Vec::new();
        if !self.unwind {
            return Ok(out);
        }
        for k in keys {
            let p = self.place(body, k, Some(base), span)?;
            if !self.quiet(body, &p)? {
                out.push(Leaf {
                    place: p,
                    lits: Vec::new(),
                    tested: Vec::new(),
                });
            }
        }
        let ends = self.collect(body, rest, base, known.clone(), &[], false, &mut out, span)?;
        let first = ends.first().cloned().unwrap_or_default();
        let env: BTreeMap<u32, bool> = first
            .into_iter()
            .filter(|(k, v)| ends.iter().all(|e| e.get(k) == Some(v)))
            .collect();
        out.extend(self.chain_leaves(body, chain, None, env, span)?);
        Ok(out)
    }

    /// True when the steps run code: a flag set, or a drop of a place that is not quiet.
    fn effectful(
        &self,
        body: &Body<'tcx>,
        steps: &[Step],
        base: &(String, Place<'tcx>),
        span: rustc_span::Span,
    ) -> Res<bool> {
        for s in steps {
            let yes = match s {
                Step::Drop(k) => {
                    let mut any = false;
                    for k in self.leaf_keys(body, k) {
                        any |= !self.quiet(body, &self.place(body, &k, Some(base), span)?)?;
                    }
                    any
                }
                Step::Free => false,
                Step::Set(..) => true,
                Step::Flag(_, a, b) => {
                    self.effectful(body, a, base, span)? || self.effectful(body, b, base, span)?
                }
                Step::Variant(_, arms) => {
                    let mut any = false;
                    for a in arms {
                        any |= self.effectful(body, &a.1, base, span)?;
                    }
                    any
                }
            };
            if yes {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The IR of an elaborated drop, from the end of block cur. A test becomes a switch or a
    /// match whose arms meet in a new block, which becomes cur. known holds the flags that a set
    /// of this drop decided. after holds the steps of the drop after these, and chain the
    /// cleanup chain of the unwind edge of the whole drop (drop_unwind).
    #[allow(clippy::too_many_arguments)]
    fn lower(
        &mut self,
        body: &mut Body<'tcx>,
        steps: &[Step],
        after: &[Step],
        chain: &[usize],
        base: &(String, Place<'tcx>),
        known: &mut BTreeMap<u32, bool>,
        cur: &mut usize,
        span: rustc_span::Span,
    ) -> Res<()> {
        let tcx = self.cx.tcx;
        for (idx, st) in steps.iter().enumerate() {
            let rest: Vec<Step> = steps[idx + 1..].iter().chain(after).cloned().collect();
            match st {
                Step::Drop(k) => {
                    let keys = self.leaf_keys(body, k);
                    for (j, k) in keys.iter().enumerate() {
                        let p = self.place(body, k, Some(base), span)?;
                        if self.quiet(body, &p)? {
                            continue;
                        }
                        let unwind = self.drop_unwind(
                            body,
                            &keys[j + 1..],
                            &rest,
                            chain,
                            base,
                            known,
                            span,
                        )?;
                        self.leaf_drop(body, *cur, p, span, unwind, chain)?;
                    }
                }
                Step::Free => {}
                Step::Set(f, v) => {
                    known.insert(*f, *v);
                    let s = self.set(body, *f, *v, span);
                    body.blocks[*cur].stmts.push(s);
                }
                Step::Flag(f, no, yes) => {
                    if let Some(v) = known.get(f).copied() {
                        self.lower(
                            body,
                            if v { yes } else { no },
                            &rest,
                            chain,
                            base,
                            known,
                            cur,
                            span,
                        )?;
                        continue;
                    }
                    let (en, ey) = (
                        self.effectful(body, no, base, span)?,
                        self.effectful(body, yes, base, span)?,
                    );
                    if !en && !ey {
                        continue;
                    }
                    let flag = self.flag(body, *f);
                    // One drop when the flag is up: drop_glue_if.
                    let single = match (en, &yes[..]) {
                        (false, [Step::Drop(k)]) => {
                            Some(self.leaf_keys(body, k)).filter(|ks| ks.len() == 1)
                        }
                        _ => None,
                    };
                    if let Some(k) = single.and_then(|ks| ks.into_iter().next()) {
                        let p = self.place(body, &k, Some(base), span)?;
                        crate::drops::refuse(self.cx, self.tenv, body, &[p], span)?;
                        let unit = body.fresh(tcx.types.unit);
                        body.blocks[*cur].stmts.push(Stmt {
                            kind: StmtKind::Assign(
                                Place::from(unit),
                                Rv::DropGlueIf(Operand::Copy(Place::from(flag)), Operand::Copy(p)),
                            ),
                            span,
                        });
                        let unwind =
                            self.drop_unwind(body, &[], &rest, chain, base, known, span)?;
                        if !unwind.is_empty() || self.runs_lent(body) {
                            let i = body.blocks[*cur].stmts.len() - 1;
                            self.mark(body, *cur, i, unwind, chain, span)?;
                        }
                        continue;
                    }
                    let (a, b, join) = (
                        self.new_block(body, span),
                        self.new_block(body, span),
                        self.new_block(body, span),
                    );
                    body.blocks[*cur].term = Term::Switch {
                        discr: Operand::Copy(Place::from(flag)),
                        values: vec![0],
                        targets: vec![a, b],
                    };
                    let (mut ka, mut kb) = (known.clone(), known.clone());
                    ka.insert(*f, false);
                    kb.insert(*f, true);
                    let (mut ca, mut cb) = (a, b);
                    self.lower(body, no, &rest, chain, base, &mut ka, &mut ca, span)?;
                    self.lower(body, yes, &rest, chain, base, &mut kb, &mut cb, span)?;
                    body.blocks[ca].term = Term::Goto(join);
                    body.blocks[cb].term = Term::Goto(join);
                    *known = ka
                        .into_iter()
                        .filter(|(k, v)| kb.get(k) == Some(v))
                        .collect();
                    *cur = join;
                }
                Step::Variant(k, arms) => {
                    let mut any = false;
                    for a in arms {
                        any |= self.effectful(body, &a.1, base, span)?;
                    }
                    if !any {
                        continue;
                    }
                    let p = self.place(body, k, Some(base), span)?;
                    let n = match body.place_ty(tcx, p).ty.kind() {
                        ty::Adt(adt, _) if adt.is_enum() => adt.variants().len() as u32,
                        _ => {
                            return self.err(
                                span,
                                format!("the table tests the variant of {k}, which is not an enum"),
                            );
                        }
                    };
                    let listed: BTreeSet<u32> =
                        arms.iter().filter_map(|a| a.0.clone()).flatten().collect();
                    let join = self.new_block(body, span);
                    let mut match_arms = Vec::new();
                    let mut otherwise = None;
                    let mut knowns: Vec<BTreeMap<u32, bool>> = Vec::new();
                    for (vs, arm) in arms {
                        let these: Vec<u32> = match vs {
                            Some(vs) => vs.clone(),
                            None => (0..n).filter(|v| !listed.contains(v)).collect(),
                        };
                        if these.is_empty() {
                            continue;
                        }
                        let blk = self.new_block(body, span);
                        let mut k2 = known.clone();
                        let mut c2 = blk;
                        self.lower(body, arm, &rest, chain, base, &mut k2, &mut c2, span)?;
                        body.blocks[c2].term = Term::Goto(join);
                        knowns.push(k2);
                        match vs {
                            Some(_) => match_arms.extend(these.iter().map(|v| (*v, blk))),
                            None => otherwise = Some(blk),
                        }
                    }
                    body.blocks[*cur].term = Term::Match {
                        place: p,
                        arms: match_arms,
                        otherwise,
                    };
                    let first = knowns.first().cloned().unwrap_or_default();
                    *known = first
                        .into_iter()
                        .filter(|(k, v)| knowns.iter().all(|m| m.get(k) == Some(v)))
                        .collect();
                    *cur = join;
                }
            }
        }
        Ok(())
    }

    /// The leaves of the drop path ys of a yield, without the drop of the awaited future. env
    /// holds the flags known at the point where the cleanup is built.
    fn leaves(
        &self,
        body: &Body<'tcx>,
        ys: &[usize],
        awaitee: &str,
        env: &BTreeMap<u32, bool>,
        span: rustc_span::Span,
    ) -> Res<Vec<Leaf<'tcx>>> {
        let mut out = Vec::new();
        let mut env = env.clone();
        for y in ys {
            let (before, after) = self.table.sets.get(y).cloned().unwrap_or_default();
            for (_, f, v) in before {
                env.insert(f, v);
            }
            if let Some((pb, steps)) = self.table.drops.get(y) {
                // The drop of the whole environment names its captures one by one (leaf_keys).
                let whole_env = body.env.is_some() && (pb == "1" || pb == "1*");
                let at = if whole_env {
                    Place::from(Local::from_usize(1))
                } else {
                    self.place(body, pb, None, span)?
                };
                let base = (pb.clone(), at);
                let skip = pb == awaitee;
                let mut found = Vec::new();
                let ends =
                    self.collect(body, steps, &base, env.clone(), &[], skip, &mut found, span)?;
                out.extend(found);
                // A path whose arms leave different flags reads them no further: keep only what
                // every arm agrees on.
                let first = ends.first().cloned().unwrap_or_default();
                env = first
                    .into_iter()
                    .filter(|(k, v)| ends.iter().all(|e| e.get(k) == Some(v)))
                    .collect();
            }
            for (f, v) in after {
                env.insert(f, v);
            }
        }
        Ok(out)
    }

    /// Walks an elaborated drop in the state env, with the tests lits on the way, and returns the
    /// flag states it ends in. A test that env decides takes its arm. Others become tests of the
    /// leaves after them. With skip set, the drops are not leaves (the awaited future).
    #[allow(clippy::too_many_arguments)]
    fn collect(
        &self,
        body: &Body<'tcx>,
        steps: &[Step],
        base: &(String, Place<'tcx>),
        mut env: BTreeMap<u32, bool>,
        lits: &[(Lit, Option<(String, Place<'tcx>)>)],
        skip: bool,
        out: &mut Vec<Leaf<'tcx>>,
        span: rustc_span::Span,
    ) -> Res<Vec<BTreeMap<u32, bool>>> {
        for (k, st) in steps.iter().enumerate() {
            match st {
                Step::Drop(key) => {
                    if skip {
                        continue;
                    }
                    for key in self.leaf_keys(body, key) {
                        let p = self.place(body, &key, Some(base), span)?;
                        if !self.quiet(body, &p)? {
                            let tested = lits.iter().filter_map(|l| l.1.clone()).collect();
                            out.push(Leaf {
                                place: p,
                                lits: lits.iter().map(|l| l.0.clone()).collect(),
                                tested,
                            });
                        }
                    }
                }
                Step::Free => {}
                Step::Set(f, v) => {
                    env.insert(*f, *v);
                }
                Step::Flag(f, no, yes) => {
                    let rest = &steps[k + 1..];
                    if let Some(v) = env.get(f).copied() {
                        let arm: Vec<Step> = (if v { yes } else { no })
                            .iter()
                            .chain(rest)
                            .cloned()
                            .collect();
                        return self.collect(body, &arm, base, env, lits, skip, out, span);
                    }
                    let mut ends = Vec::new();
                    for (v, arm) in [(false, no), (true, yes)] {
                        let mut e = env.clone();
                        e.insert(*f, v);
                        let mut l = lits.to_vec();
                        l.push((Lit::Flag(*f, v), None));
                        let steps: Vec<Step> = arm.iter().chain(rest).cloned().collect();
                        ends.extend(self.collect(body, &steps, base, e, &l, skip, out, span)?);
                    }
                    return Ok(ends);
                }
                Step::Variant(key, arms) => {
                    let rest = &steps[k + 1..];
                    let p = self.place(body, key, Some(base), span)?;
                    let n = match body.place_ty(self.cx.tcx, p).ty.kind() {
                        ty::Adt(adt, _) if adt.is_enum() => adt.variants().len() as u32,
                        _ => {
                            return self.err(
                                span,
                                format!(
                                    "the table tests the variant of {key}, which is not an enum"
                                ),
                            );
                        }
                    };
                    let listed: BTreeSet<u32> =
                        arms.iter().filter_map(|a| a.0.clone()).flatten().collect();
                    let mut ends = Vec::new();
                    for (vs, arm) in arms {
                        let these: Vec<u32> = match vs {
                            Some(vs) => vs.clone(),
                            None => (0..n).filter(|v| !listed.contains(v)).collect(),
                        };
                        if these.is_empty() {
                            continue;
                        }
                        let mut l = lits.to_vec();
                        if these.len() < n as usize {
                            l.push((Lit::Variant(key.clone(), these), Some((key.clone(), p))));
                        }
                        let steps: Vec<Step> = arm.iter().chain(rest).cloned().collect();
                        ends.extend(self.collect(
                            body,
                            &steps,
                            base,
                            env.clone(),
                            &l,
                            skip,
                            out,
                            span,
                        )?);
                    }
                    return Ok(ends);
                }
            }
        }
        Ok(vec![env])
    }

    /// The statements right after the await or the call at (x, i) that write back what it
    /// borrowed (borrows.rs await_ and after_write): each new value into its place, then the
    /// write-backs of the references that place stands for.
    fn group(&self, body: &Body<'tcx>, x: usize, i: usize) -> Vec<usize> {
        let stmts = &body.blocks[x].stmts;
        let (StmtKind::Await { outs, .. } | StmtKind::Call { outs, .. }) = &stmts[i].kind else {
            return Vec::new();
        };
        let span = stmts[i].span;
        let mut out = Vec::new();
        for (j, s) in stmts.iter().enumerate().skip(i + 1) {
            let ok = s.span == span
                && match &s.kind {
                    StmtKind::Assign(_, Rv::Use(Operand::Move(o))) => {
                        o.projection.is_empty() && outs.contains(&o.local)
                    }
                    StmtKind::Assign(_, Rv::Apply(..) | Rv::Finish(..)) => true,
                    StmtKind::Assign(_, Rv::Model("core.slice.MutSlice.backing", _)) => true,
                    _ => false,
                };
            if !ok {
                break;
            }
            out.push(j);
        }
        out
    }

    /// The statement that makes the future the await at (b, i) polls, when only moves of that
    /// future and flag sets lie between them: its block, its index, the local it makes, and the
    /// flags that the sets between give at the await. The walk goes back through blocks that
    /// have one predecessor, which jumps to them.
    fn maker(
        &self,
        body: &Body<'tcx>,
        b: usize,
        i: usize,
        fut: Local,
    ) -> Option<(usize, usize, Local, BTreeMap<u32, bool>)> {
        let preds = crate::cfg::preds(body);
        let (mut blk, mut end, mut cur) = (b, i, fut);
        let mut env = BTreeMap::new();
        loop {
            for k in (0..end).rev() {
                let s = &body.blocks[blk].stmts[k];
                if let Some((f, v)) = self.flag_set(s) {
                    env.entry(f).or_insert(v);
                    continue;
                }
                match &s.kind {
                    StmtKind::Unwind(..) => continue,
                    StmtKind::Assign(
                        d,
                        Rv::Use(Operand::Move(src)) | Rv::Mir(Rvalue::Use(Operand::Move(src), _)),
                    ) if d.as_local() == Some(cur) && src.projection.is_empty() => cur = src.local,
                    StmtKind::Call { dest, .. } if dest.as_local() == Some(cur) => {
                        return Some((blk, k, cur, env));
                    }
                    StmtKind::Assign(d, Rv::Mir(Rvalue::Aggregate(kind, _)))
                        if d.as_local() == Some(cur)
                            && matches!(
                                **kind,
                                rustc_middle::mir::AggregateKind::Coroutine(..)
                            ) =>
                    {
                        return Some((blk, k, cur, env));
                    }
                    _ => return None,
                }
            }
            let [p] = preds[blk][..] else { return None };
            if !matches!(body.blocks[p].term, Term::Goto(t) if t == blk) {
                return None;
            }
            (blk, end) = (p, body.blocks[p].stmts.len());
        }
    }

    /// The await at (x, i): the cleanup it owes, or the lent of the future it awaits.
    fn plan(&mut self, body: &mut Body<'tcx>, x: usize, i: usize) -> Res<Plan<'tcx>> {
        use rustc_middle::mir::AggregateKind;
        let cx = self.cx;
        let s = body.blocks[x].stmts[i].clone();
        let StmtKind::Await {
            fut, path, outs, ..
        } = &s.kind
        else {
            unreachable!()
        };
        let span = s.span;
        let cpath: Vec<String> = path.iter().map(|p| crate::drops2::canon(body, p)).collect();
        let places = |ys: &Vec<usize>| -> Vec<String> {
            ys.iter()
                .filter_map(|y| self.table.drops.get(y).map(|d| d.0.clone()))
                .collect()
        };
        let cands: Vec<Vec<usize>> = self
            .table
            .yields
            .values()
            .filter(|ys| places(ys) == cpath)
            .cloned()
            .collect();
        // Yields whose drop paths drop the same places may share the blocks that drop them, and
        // differ in blocks that do nothing: then any of them gives the same cleanup.
        let effect = |ys: &Vec<usize>| -> Vec<usize> {
            ys.iter()
                .copied()
                .filter(|y| self.table.drops.contains_key(y) || self.table.sets.contains_key(y))
                .collect()
        };
        let ys = match &cands[..] {
            [] => {
                return self.err(
                    span,
                    format!("no yield of rustc has the drop path [{}]", cpath.join(" ")),
                );
            }
            [ys, rest @ ..] if rest.iter().all(|o| effect(o) == effect(ys)) => ys.clone(),
            _ => {
                return self.err(
                    span,
                    format!(
                        "{} yields of rustc have the drop path [{}] and drop it differently",
                        cands.len(),
                        cpath.join(" ")
                    ),
                );
            }
        };
        let awaitee = crate::drops2::canon(body, fut);
        let leaves = self.leaves(body, &ys, &awaitee, &BTreeMap::new(), span)?;
        let group = self.group(body, x, i);
        let written: Vec<Place<'tcx>> = group
            .iter()
            .filter_map(|j| match &body.blocks[x].stmts[*j].kind {
                StmtKind::Assign(p, _) => Some(*p),
                _ => None,
            })
            .collect();
        let overlaps = |a: &Place<'tcx>, b: &Place<'tcx>| {
            a.local == b.local
                && a.projection
                    .iter()
                    .zip(b.projection.iter())
                    .all(|(p, q)| p == q)
        };
        // The locals that hold the values of the lent captures: a capture, or the cursor that
        // took it over and the function from the cursor's window to it.
        let caps: Vec<Local> = body
            .lent
            .as_ref()
            .map(|l| l.caps.clone())
            .unwrap_or_default();
        let cap_roots: Vec<Local> = caps
            .iter()
            .flat_map(|c| match body.cursor_of.get(c) {
                Some((cursor, w)) => vec![*cursor, *w],
                None => vec![*c],
            })
            .collect();
        let affected = leaves
            .iter()
            .any(|l| written.iter().any(|w| overlaps(&l.place, w)));
        let relend = cap_roots
            .iter()
            .any(|c| written.iter().any(|w| w.local == *c));
        if !affected && !relend {
            return Ok(Plan {
                at: (x, i),
                leaves,
                lent: None,
            });
        }
        // The lent is built where the future is made. What it reads must be what the await sees,
        // so only moves of the future and flag sets may lie between the two: a value made or
        // assigned there, such as a region of UninitSlice::new, would be missing or stale.
        let Some((mb, mi, made, env)) = self.maker(body, x, i, fut.local) else {
            return self.err(span, "the awaited future takes the drops of this body as its lent (it borrows by &mut a place that a drop of this body, or the lent of this body, reads while it waits), and its lent is built where it is made: a statement other than a move of the future lies between where it is made and this await, and the lent would miss what that statement makes or changes, such as a region of UninitSlice::new");
        };
        let takes = match &body.blocks[mb].stmts[mi].kind {
            // A function whose body is not generated takes lent as well (stub_lent_param).
            StmtKind::Call {
                func: Callee::Fn(def, _),
                ..
            } => crate::drops::returned_coroutine(cx, *def)
                .or_else(|| future_coroutine(cx, *def))
                .is_some_and(|(c, args)| takes_lent(cx, c, args)),
            StmtKind::Assign(_, Rv::Mir(Rvalue::Aggregate(kind, _))) => {
                matches!(**kind, AggregateKind::Coroutine(c, args) if takes_lent(cx, c, args))
            }
            _ => false,
        };
        if !takes {
            return self.err(span, "the awaited future borrows by &mut a place that a drop of this body reads while it waits, and is not the future of a coroutine (a hand-written future, a model of a dependency), so it cannot take those drops (lent)");
        }
        let leaves = self.leaves(body, &ys, &awaitee, &env, span)?;
        let replay: Vec<Stmt<'tcx>> = group
            .iter()
            .map(|j| body.blocks[x].stmts[*j].clone())
            .collect();
        let mut needs = Vec::new();
        for l in &leaves {
            let mut roots = vec![l.place.local];
            roots.extend(l.tested.iter().map(|t| t.1.local));
            needs.push(needed(&replay, &roots));
        }
        // A write-back that runs code is replayed in each entry of the lent of this body, as
        // for the leaves (emit_body.rs lent_list_fn).
        let cap_needs = needed(&replay, &cap_roots);
        let lent = LentPlan {
            made_at: (mb, mi),
            made,
            fut: fut.local,
            outs: outs.clone(),
            replay,
            needs,
            cap_needs,
        };
        Ok(Plan {
            at: (x, i),
            leaves,
            lent: Some(lent),
        })
    }

    /// Each await of the body: the leaves of the drop path of its yield, as its cleanup list or
    /// as the lent of the future it awaits.
    fn awaits(&mut self, body: &mut Body<'tcx>) -> Res<()> {
        let mut sites = Vec::new();
        for x in crate::cfg::rpo(body) {
            for (i, s) in body.blocks[x].stmts.iter().enumerate() {
                if matches!(s.kind, StmtKind::Await { .. }) {
                    sites.push((x, i));
                }
            }
        }
        let mut plans = Vec::new();
        for (x, i) in sites {
            plans.push(self.plan(body, x, i)?);
        }
        // Guards are computed in front of the statement where the cleanup is built: the await,
        // or where the future of a lent await is made. Code put in front of a statement splits
        // its block, so the last place goes first and the others keep their place.
        let mut inserts: Vec<((usize, usize), Vec<(Local, Leaf<'tcx>)>)> = Vec::new();
        for plan in plans {
            let at = before_marker(
                body,
                plan.lent.as_ref().map(|l| l.made_at).unwrap_or(plan.at),
            );
            let span = body.blocks[plan.at.0].stmts[plan.at.1].span;
            // The guards of a lent site are computed where the future is made, so they must not
            // read what the future writes back.
            if let Some(l) = &plan.lent {
                let written: Vec<Local> = l
                    .replay
                    .iter()
                    .filter_map(|s| {
                        if let StmtKind::Assign(p, _) = &s.kind {
                            Some(p.local)
                        } else {
                            None
                        }
                    })
                    .collect();
                for leaf in &plan.leaves {
                    let payload = leaf
                        .place
                        .projection
                        .iter()
                        .any(|e| matches!(e, PlaceElem::Downcast(..)));
                    if leaf.tested.iter().any(|t| written.contains(&t.1.local))
                        || (payload && written.contains(&leaf.place.local))
                    {
                        return self.err(span, "a cleanup of this await tests the variant of a value that the awaited future borrows by &mut");
                    }
                }
            }
            let (entries, guarded) = self.entries(body, plan.leaves, span)?;
            match plan.lent {
                None => {
                    if let StmtKind::Await { drops, .. } =
                        &mut body.blocks[plan.at.0].stmts[plan.at.1].kind
                    {
                        *drops = entries;
                    }
                }
                Some(l) => {
                    let site = LentSite {
                        fut: Some(l.fut),
                        outs: l.outs,
                        drops: entries,
                        replay: l.replay,
                        needs: l.needs,
                        cap_needs: l.cap_needs,
                    };
                    body.lent_sites.insert(l.made, site);
                }
            }
            if !guarded.is_empty() {
                inserts.push((at, guarded));
            }
        }
        inserts.sort_by(|a, b| b.0.cmp(&a.0));
        for ((x, i), guarded) in inserts {
            let span = body.blocks[x].stmts[i].span;
            self.guards(body, x, i, &guarded, span)?;
        }
        Ok(())
    }

    /// The entries of a cleanup list for leaves, each with its guard: none, rustc's flag, or a
    /// local that the guard code computes (guards), which comes back with its leaf.
    #[allow(clippy::type_complexity)]
    fn entries(
        &mut self,
        body: &mut Body<'tcx>,
        leaves: Vec<Leaf<'tcx>>,
        span: rustc_span::Span,
    ) -> Res<(Vec<(Option<Local>, Place<'tcx>)>, Vec<(Local, Leaf<'tcx>)>)> {
        let mut entries = Vec::new();
        let mut guarded = Vec::new();
        for leaf in leaves {
            crate::drops::refuse(self.cx, self.tenv, body, &[leaf.place], span)?;
            let payload = leaf
                .place
                .projection
                .iter()
                .any(|e| matches!(e, PlaceElem::Downcast(..)))
                && leaf.lits.iter().any(|l| matches!(l, Lit::Variant(..)));
            if payload {
                // A part of the payload of an enum is read only where its variant is known:
                // the guard code puts it into an Option, whose drop drops it (shadows).
                let o = self.option_of(body, leaf.place, span)?;
                guarded.push((o, leaf.clone()));
                entries.push((None, Place::from(o)));
                continue;
            }
            let guard = match &leaf.lits[..] {
                [] => None,
                [Lit::Flag(f, true)] => Some(self.flag(body, *f)),
                _ => {
                    let g = body.fresh(self.cx.tcx.types.bool);
                    guarded.push((g, leaf.clone()));
                    Some(g)
                }
            };
            entries.push((guard, leaf.place));
        }
        Ok((entries, guarded))
    }

    /// Computes each guard of guarded in front of statement i of block x: g is true when every
    /// test of its leaf holds. Flags make a conjunction, a variant test a match.
    fn guards(
        &mut self,
        body: &mut Body<'tcx>,
        x: usize,
        i: usize,
        guarded: &[(Local, Leaf<'tcx>)],
        span: rustc_span::Span,
    ) -> Res<()> {
        let tcx = self.cx.tcx;
        let tail = body.blocks[x].stmts.split_off(i);
        let term = std::mem::replace(&mut body.blocks[x].term, Term::Unreachable);
        let mut cur = x;
        let assign = |g: Local, rv: Rv<'tcx>| Stmt {
            kind: StmtKind::Assign(Place::from(g), rv),
            span,
        };
        for (g, leaf) in guarded {
            if body.locals[g.as_usize()].ty != tcx.types.bool {
                cur = self.payload_guard(body, cur, *g, leaf, span)?;
                continue;
            }
            let flags: Vec<(u32, bool)> = leaf
                .lits
                .iter()
                .filter_map(|l| {
                    if let Lit::Flag(f, v) = l {
                        Some((*f, *v))
                    } else {
                        None
                    }
                })
                .collect();
            let variants: Vec<(Place<'tcx>, Vec<u32>)> = leaf
                .lits
                .iter()
                .filter_map(|l| {
                    if let Lit::Variant(k, vs) = l {
                        leaf.tested
                            .iter()
                            .find(|t| &t.0 == k)
                            .map(|t| (t.1, vs.clone()))
                    } else {
                        None
                    }
                })
                .collect();
            // The flags, one conjunction.
            let mut first = true;
            for (f, v) in &flags {
                let fl = Operand::Copy(Place::from(self.flag(body, *f)));
                let lit = if *v {
                    fl
                } else {
                    let t = body.fresh(tcx.types.bool);
                    body.blocks[cur]
                        .stmts
                        .push(assign(t, Rv::Mir(Rvalue::UnaryOp(UnOp::Not, fl))));
                    Operand::Copy(Place::from(t))
                };
                let rv = if first {
                    Rv::Use(lit)
                } else {
                    Rv::Mir(Rvalue::BinaryOp(
                        BinOp::BitAnd,
                        Box::new((Operand::Copy(Place::from(*g)), lit)),
                    ))
                };
                body.blocks[cur].stmts.push(assign(*g, rv));
                first = false;
            }
            if variants.is_empty() {
                continue;
            }
            // Each variant test: a match whose listed arms keep g and whose other arm clears it.
            if first {
                body.blocks[cur]
                    .stmts
                    .push(assign(*g, Rv::Model("true", vec![])));
            }
            for (p, vs) in variants {
                let (yes, no, join) = (
                    self.new_block(body, span),
                    self.new_block(body, span),
                    self.new_block(body, span),
                );
                body.blocks[cur].term = Term::Match {
                    place: p,
                    arms: vs.iter().map(|v| (*v, yes)).collect(),
                    otherwise: Some(no),
                };
                body.blocks[yes].term = Term::Goto(join);
                body.blocks[no]
                    .stmts
                    .push(assign(*g, Rv::Model("false", vec![])));
                body.blocks[no].term = Term::Goto(join);
                cur = join;
            }
        }
        body.blocks[cur].stmts.extend(tail);
        body.blocks[cur].term = term;
        Ok(())
    }
}

impl<'a, 'b, 'tcx> Gen<'a, 'b, 'tcx> {
    /// Removes each flag set that no read sees: rustc sets a flag wherever what it stands for
    /// changes, and only a drop, a test or a guard reads it. A lent site reads the guards of its
    /// cleanups where its future is made.
    fn prune(&self, body: &mut Body<'tcx>) {
        let tcx = self.cx.tcx;
        let flags: BTreeSet<Local> = self.flag_of.keys().copied().collect();
        let succs = crate::cfg::succs(body);
        let order = crate::cfg::rpo(body);
        let n = body.blocks.len();
        let reads = |s: &Stmt<'tcx>| -> Vec<Local> {
            let mut s2 = s.clone();
            let mut out = crate::visit::stmt_reads(tcx, &mut s2);
            let made = match &s.kind {
                StmtKind::Call { dest, .. }
                | StmtKind::Assign(dest, Rv::Mir(Rvalue::Aggregate(..))) => dest.as_local(),
                _ => None,
            };
            if let Some(site) = made.and_then(|m| body.lent_sites.get(&m)) {
                out.extend(site.drops.iter().filter_map(|d| d.0));
            }
            out.retain(|l| flags.contains(l));
            out
        };
        let term_reads = |b: usize| -> Vec<Local> {
            let mut t = body.blocks[b].term.clone();
            crate::visit::term_reads(tcx, &mut t)
                .into_iter()
                .filter(|l| flags.contains(l))
                .collect()
        };
        let mut live_in: Vec<BTreeSet<Local>> = vec![BTreeSet::new(); n];
        let mut dead: BTreeSet<(usize, usize)> = BTreeSet::new();
        for pass in 0..2 {
            loop {
                let mut changed = false;
                for &b in order.iter().rev() {
                    let mut live: BTreeSet<Local> = succs[b]
                        .iter()
                        .flat_map(|t| live_in[*t].iter().copied())
                        .collect();
                    live.extend(term_reads(b));
                    for (i, s) in body.blocks[b].stmts.iter().enumerate().rev() {
                        match self.flag_set(s) {
                            Some(_) => {
                                let StmtKind::Assign(p, _) = &s.kind else {
                                    unreachable!()
                                };
                                if pass == 1 && !live.contains(&p.local) {
                                    dead.insert((b, i));
                                }
                                live.remove(&p.local);
                            }
                            None => live.extend(reads(s)),
                        }
                    }
                    if live != live_in[b] {
                        live_in[b] = live;
                        changed = true;
                    }
                }
                if !changed || pass == 1 {
                    break;
                }
            }
        }
        for (b, i) in dead.into_iter().rev() {
            body.blocks[b].stmts.remove(i);
        }
    }

    /// A fresh local of type Option of the type of p.
    fn option_of(
        &self,
        body: &mut Body<'tcx>,
        p: Place<'tcx>,
        span: rustc_span::Span,
    ) -> Res<Local> {
        let tcx = self.cx.tcx;
        let Some(option) = tcx.get_diagnostic_item(rustc_span::sym::Option) else {
            return self.err(span, "the type Option is missing");
        };
        let pty = body.place_ty(tcx, p).ty;
        Ok(body.fresh(Ty::new_adt(
            tcx,
            tcx.adt_def(option),
            tcx.mk_args(&[pty.into()]),
        )))
    }

    /// The value of an Option of type o.ty: Some of the operand, or None.
    fn option_value(&self, body: &Body<'tcx>, o: Local, value: Option<Operand<'tcx>>) -> Rv<'tcx> {
        let ty::Adt(adt, args) = body.locals[o.as_usize()].ty.kind() else {
            unreachable!("an Option")
        };
        let (v, ops) = match value {
            Some(op) => (1, vec![op]),
            None => (0, Vec::new()),
        };
        Rv::Mir(Rvalue::Aggregate(
            Box::new(rustc_middle::mir::AggregateKind::Adt(
                adt.did(),
                VariantIdx::from_u32(v),
                *args,
                None,
                None,
            )),
            rustc_index::IndexVec::from_raw(ops),
        ))
    }

    /// From the end of block cur: o is None, then Some of the leaf where every test of the leaf
    /// holds, read inside those tests. Returns the block where the tests meet.
    fn payload_guard(
        &mut self,
        body: &mut Body<'tcx>,
        cur: usize,
        o: Local,
        leaf: &Leaf<'tcx>,
        span: rustc_span::Span,
    ) -> Res<usize> {
        let none = self.option_value(body, o, None);
        body.blocks[cur].stmts.push(Stmt {
            kind: StmtKind::Assign(Place::from(o), none),
            span,
        });
        let join = self.new_block(body, span);
        let mut at = cur;
        for lit in &leaf.lits {
            let next = self.new_block(body, span);
            match lit {
                Lit::Flag(f, v) => {
                    let fl = Operand::Copy(Place::from(self.flag(body, *f)));
                    let targets = if *v {
                        vec![join, next]
                    } else {
                        vec![next, join]
                    };
                    body.blocks[at].term = Term::Switch {
                        discr: fl,
                        values: vec![0],
                        targets,
                    };
                }
                Lit::Variant(k, vs) => {
                    let Some(p) = leaf.tested.iter().find(|t| &t.0 == k).map(|t| t.1) else {
                        return self.err(span, format!("the variant test of {k} lost its place"));
                    };
                    body.blocks[at].term = Term::Match {
                        place: p,
                        arms: vs.iter().map(|v| (*v, next)).collect(),
                        otherwise: Some(join),
                    };
                }
            }
            at = next;
        }
        let some = self.option_value(body, o, Some(Operand::Copy(leaf.place)));
        body.blocks[at].stmts.push(Stmt {
            kind: StmtKind::Assign(Place::from(o), some),
            span,
        });
        body.blocks[at].term = Term::Goto(join);
        Ok(join)
    }
}

/// What an await owes: its leaves, and the lent site when the future takes them.
struct Plan<'tcx> {
    at: (usize, usize),
    leaves: Vec<Leaf<'tcx>>,
    lent: Option<LentPlan<'tcx>>,
}

struct LentPlan<'tcx> {
    made_at: (usize, usize),
    made: Local,
    fut: Local,
    outs: Vec<Local>,
    replay: Vec<Stmt<'tcx>>,
    needs: Vec<Vec<usize>>,
    cap_needs: Vec<usize>,
}

/// The statements of replay, in order, that the values of roots depend on: each that writes a
/// root, and in turn each that writes what such a statement reads.
fn needed(replay: &[Stmt<'_>], roots: &[Local]) -> Vec<usize> {
    let mut want: BTreeSet<Local> = roots.iter().copied().collect();
    let mut out = Vec::new();
    for (j, s) in replay.iter().enumerate().rev() {
        let StmtKind::Assign(d, rv) = &s.kind else {
            continue;
        };
        if !want.contains(&d.local) {
            continue;
        }
        out.push(j);
        let ops: Vec<&Operand<'_>> = match rv {
            Rv::Use(o) | Rv::Finish(o) => vec![o],
            Rv::Apply(f, v) => vec![f, v],
            Rv::Model(_, ops) => ops.iter().collect(),
            _ => Vec::new(),
        };
        for o in ops {
            if let Some(p) = o.place() {
                want.insert(p.local);
            }
        }
    }
    out.reverse();
    out
}

impl<'a, 'b, 'tcx> Gen<'a, 'b, 'tcx> {
    /// A drop under a flag reads the Lean variable of its local, which is bound only where every
    /// path to it assigned the local. A local that rustc initialises on some paths only (its flag
    /// tells which) gets a shadow of type Option: None at the start, Some of the local after each
    /// write to it. The guarded drop then drops the shadow, whose drop is the drop of its content
    /// (Std CoreData: Destruct of Option), and which is bound on every path.
    ///
    /// ```text
    ///  let a; if c { a = D(1) }      shadow := none ; if c then (a := D 1 ; shadow := some a)
    ///  drop_glue_if f a              drop_glue_if f shadow       f true: shadow = some a
    /// ```
    fn shadows(&mut self, body: &mut Body<'tcx>) -> Res<()> {
        let tcx = self.cx.tcx;
        let order = crate::cfg::rpo(body);
        let preds = crate::cfg::preds(body);
        let n = body.blocks.len();
        // Locals assigned on every path: parameters and captures at the start, then each whole
        // assignment.
        let mut start: BTreeSet<Local> = (1..=body.arg_count).map(Local::from_usize).collect();
        start.extend(body.caps.iter().copied());
        let all: BTreeSet<Local> = (0..body.locals.len()).map(Local::from_usize).collect();
        let mut out: Vec<BTreeSet<Local>> = vec![all.clone(); n];
        let entry = |b: usize, out: &Vec<BTreeSet<Local>>| -> BTreeSet<Local> {
            if b == 0 {
                return start.clone();
            }
            let mut acc: Option<BTreeSet<Local>> = None;
            for p in &preds[b] {
                acc = Some(match acc {
                    None => out[*p].clone(),
                    Some(a) => a.intersection(&out[*p]).copied().collect(),
                });
            }
            acc.unwrap_or_default()
        };
        loop {
            let mut changed = false;
            for &b in &order {
                let mut st = entry(b, &out);
                for s in &body.blocks[b].stmts {
                    st.extend(crate::visit::stmt_defs(s));
                }
                if st != out[b] {
                    out[b] = st;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        // The guarded drops whose local is not assigned on every path to them.
        let made_at: BTreeMap<(usize, usize), Local> = BTreeMap::new();
        let _ = made_at;
        let mut lent_at: BTreeMap<usize, Vec<(usize, Local)>> = BTreeMap::new();
        for &b in &order {
            for (i, s) in body.blocks[b].stmts.iter().enumerate() {
                let made = match &s.kind {
                    StmtKind::Call { dest, .. }
                    | StmtKind::Assign(dest, Rv::Mir(Rvalue::Aggregate(..))) => dest.as_local(),
                    _ => None,
                };
                if let Some(m) = made.filter(|m| body.lent_sites.contains_key(m)) {
                    lent_at.entry(b).or_default().push((i, m));
                }
            }
        }
        let mut need: BTreeSet<Local> = BTreeSet::new();
        for &b in &order {
            let mut st = entry(b, &out);
            for (i, s) in body.blocks[b].stmts.iter().enumerate() {
                let mut reads: Vec<(bool, Place<'tcx>)> = Vec::new();
                match &s.kind {
                    StmtKind::Assign(_, Rv::DropGlue(Operand::Copy(p))) => reads.push((false, *p)),
                    StmtKind::Assign(_, Rv::DropGlueIf(_, Operand::Copy(p))) => {
                        reads.push((true, *p))
                    }
                    StmtKind::Await { drops, .. } | StmtKind::Unwind(drops, _) => {
                        reads.extend(drops.iter().map(|d| (d.0.is_some(), d.1)))
                    }
                    _ => {}
                }
                for (m_i, m) in lent_at.get(&b).into_iter().flatten() {
                    if *m_i == i {
                        reads.extend(
                            body.lent_sites[m]
                                .drops
                                .iter()
                                .map(|d| (d.0.is_some(), d.1)),
                        );
                    }
                }
                for (guarded, p) in reads {
                    if st.contains(&p.local) {
                        continue;
                    }
                    if !guarded || !p.projection.is_empty() {
                        return self.err(s.span, format!("a drop reads a part of a value of type {}, which is not assigned on every path to it", body.place_ty(tcx, p).ty));
                    }
                    need.insert(p.local);
                }
                st.extend(crate::visit::stmt_defs(s));
            }
        }
        if need.is_empty() {
            return Ok(());
        }
        let Some(option) = tcx.get_diagnostic_item(rustc_span::sym::Option) else {
            return self.err(body.span, "the type Option is missing");
        };
        let adt = tcx.adt_def(option);
        for l in need {
            let lty = body.locals[l.as_usize()].ty;
            let args = tcx.mk_args(&[lty.into()]);
            let sty = Ty::new_adt(tcx, adt, args);
            let shadow = body.fresh(sty);
            let agg = |v: u32, ops: Vec<Operand<'tcx>>| {
                Rv::Mir(Rvalue::Aggregate(
                    Box::new(rustc_middle::mir::AggregateKind::Adt(
                        option,
                        VariantIdx::from_u32(v),
                        args,
                        None,
                        None,
                    )),
                    rustc_index::IndexVec::from_raw(ops),
                ))
            };
            for b in 0..body.blocks.len() {
                let stmts = std::mem::take(&mut body.blocks[b].stmts);
                let mut new = Vec::new();
                for mut s in stmts {
                    let writes = match &s.kind {
                        StmtKind::Assign(p, _) => p.local == l,
                        StmtKind::Call { dest, outs, .. } | StmtKind::Await { dest, outs, .. } => {
                            dest.local == l || outs.contains(&l)
                        }
                        _ => false,
                    };
                    match &mut s.kind {
                        StmtKind::Assign(_, Rv::DropGlueIf(_, Operand::Copy(p)))
                            if p.local == l =>
                        {
                            *p = Place::from(shadow)
                        }
                        StmtKind::Await { drops, .. } | StmtKind::Unwind(drops, _) => {
                            for d in drops.iter_mut().filter(|d| d.1.local == l) {
                                d.1 = Place::from(shadow);
                            }
                        }
                        _ => {}
                    }
                    let span = s.span;
                    new.push(s);
                    if writes {
                        new.push(Stmt {
                            kind: StmtKind::Assign(
                                Place::from(shadow),
                                agg(1, vec![Operand::Copy(Place::from(l))]),
                            ),
                            span,
                        });
                    }
                }
                body.blocks[b].stmts = new;
            }
            for site in body.lent_sites.values_mut() {
                for d in site.drops.iter_mut().filter(|d| d.1.local == l) {
                    if site
                        .replay
                        .iter()
                        .any(|s| matches!(&s.kind, StmtKind::Assign(p, _) if p.local == l))
                    {
                        return self.err(body.span, "a drop reads a value that is assigned on some paths only and that the awaited future borrows");
                    }
                    d.1 = Place::from(shadow);
                }
            }
            let span = body.span;
            body.blocks[0].stmts.insert(
                0,
                Stmt {
                    kind: StmtKind::Assign(Place::from(shadow), agg(0, Vec::new())),
                    span,
                },
            );
        }
        Ok(())
    }
}

/// Functions of dependencies that change no argument they borrow by &mut before they can panic:
/// at a panic each such argument still holds the value from before the call, which is the value
/// the model has (Gen::written_check). Each row gives the source of nightly-2026-11-12 that shows
/// it. A function that is not here and changes such an argument is refused at an unwind edge.
pub const UNWIND_UNCHANGED: &[(&str, &str)] = &[
    (
        "alloc::vec::Vec::push",
        "alloc/src/vec/mod.rs:997-1013 push_mut: the only panic is in RawVec::grow_one, before the element and the length are written, and alloc/src/raw_vec/mod.rs:512-560 grow_amortized sets the pointer and capacity only after the allocation succeeded",
    ),
    (
        "alloc::vec::Vec::pop",
        "alloc/src/vec/mod.rs:2921-2932: no panic",
    ),
    (
        "alloc::collections::vec_deque::VecDeque::push_back",
        "alloc/src/collections/vec_deque/mod.rs:2387-2414 push_back_mut: a full deque grows first (2911-2922), whose only panic is the capacity overflow of RawVec::grow_one before anything changes (alloc/src/raw_vec/mod.rs:196-199, 512-560); handle_capacity_increase moves elements and cannot panic; then the length and the write. Rust run: tests/droplogs push_back_unchanged_at_panic",
    ),
    (
        "alloc::collections::vec_deque::VecDeque::push_front",
        "alloc/src/collections/vec_deque/mod.rs:2344-2371 push_front_mut: a full deque grows first (2911-2922), whose only panic is the capacity overflow of RawVec::grow_one before anything changes (alloc/src/raw_vec/mod.rs:196-199, 512-560); handle_capacity_increase moves elements and cannot panic; then the head, the length and the write. Rust run: tests/droplogs push_front_unchanged_at_panic",
    ),
    (
        "core::mem::swap",
        "core/src/mem/mod.rs:832-836: no panic, one typed_swap_nonoverlapping",
    ),
    (
        "core::mem::replace",
        "core/src/mem/mod.rs:963-985: no panic, one read and one write",
    ),
    (
        "core::option::Option::take",
        "core/src/option.rs:1902-1905: no panic, mem::replace(self, None)",
    ),
    (
        "core::option::Option::replace",
        "core/src/option.rs:1962-1964: no panic, mem::replace(self, Some(value))",
    ),
    (
        "core::mem::take",
        "core/src/mem/mod.rs:896-898: replace(dest, T::default()): the default, which may panic, is made before the replace, which does not panic",
    ),
    (
        "alloc::vec::Vec::IndexMut_I::index_mut",
        "alloc/src/vec/mod.rs:4131-4136 IndexMut::index_mut(&mut **self, index), and core/src/slice/index.rs:243-246 (usize; the ranges likewise): the index is checked, and a panic comes before the reference is returned; nothing is written",
    ),
    (
        "alloc::collections::btree::map::BTreeMap::insert",
        "alloc/src/collections/btree/map.rs:1059-1070 insert and 1515-1545 entry: the search, which runs Ord::cmp, and the drop of the new key when it is found come before any change; alloc/src/collections/btree/map/entry.rs:448-478 VacantEntry::insert_entry: after the change only the asserts of the tree's own invariants (alloc/src/collections/btree/node.rs:727, 752, 756) and node allocations, whose failure aborts",
    ),
];

/// The await models of data types (emit_body.rs, the Await arm) whose future owes nothing once
/// its poll panicked, each with the model that shows it (Gen::awaitee_owes_nothing).
pub const AWAIT_HANDS_BACK: &[(&str, &str)] = &[
    (
        "commonware_runtime.utils.handle.Handle.await",
        "Std/Handle.lean await: the await of the completion, a computation in M whose own unwind runs inside it and which owes nothing after its panic",
    ),
    (
        "futures_util.future.join.Join.await",
        "Std/Adapters.lean await: Future.join of Core, whose poll hands back the join's state at a panic of a future it holds (joinPoll) and whose loop drops that state as one entry of the unwind (ofPollStep), so it owes nothing after its panic. Its futures are computations, which run their own unwind inside their poll: a data type with a generated poll is refused where it is given to join (exact.rs data_future_to_model), and so is a computation that hides a data type whose drop runs code (poll.rs hidden_uses)",
    ),
];

/// The type that the opaque type def_id hides at args, when it is known here. A local one is
/// read from the type check of its owner: type_of would run the borrow check of the owner,
/// which steals the MIR that extraction reads (future_coroutine).
pub(crate) fn opaque_hidden<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def_id: DefId,
    args: ty::GenericArgs<'tcx>,
) -> Option<Ty<'tcx>> {
    let tcx = cx.tcx;
    match def_id.as_local() {
        Some(local) => tcx
            .typeck(tcx.parent(def_id).expect_local())
            .hidden_types
            .get(&local)
            .map(|h| h.ty.instantiate(tcx, args).skip_normalization()),
        None => Some(
            tcx.type_of(def_id)
                .instantiate(tcx, args)
                .skip_normalization(),
        ),
    }
}

/// Why the future of a trait method declared with impl Future may owe something once its poll
/// panicked, or None when it owes nothing. rpitit is the hidden result type of the method in
/// its trait. The translation gives that future the type Future T at every type
/// (types.rs ty_alias_or_dyn): a computation that runs its own drops inside its poll and owes
/// nothing after its panic. Rust drops the future of the impl it stands for as its poll left
/// it, on the unwind edge of an await or with the value that holds it. So the future of every
/// impl that rustc knows here, and of the provided body, must owe nothing too. A future that
/// hides a data type whose drop runs code, a trait object or a type parameter is refused, as
/// poll.rs hidden_uses refuses such a future given to a generic callee.
///
/// ```text
///  the impl's future hides            Rust's drop after its poll panicked
///  a coroutine (async fn or block)    nothing: the unwind of the poll ran its drops and
///                                     poisoned it
///  <T as Tr>::m::{opaque}             what the impls of that method owe, checked the same way
///  a data type without drop code      nothing
///  anything else                      refused
/// ```
pub(crate) fn rpitit_owes_nothing<'tcx>(cx: &Cx<'_, 'tcx>, rpitit: DefId) -> Res<Option<String>> {
    if let Some(done) = cx.rpitit_memo.borrow().get(&rpitit) {
        return Ok(done.clone());
    }
    // A method being checked owes nothing so far: a forward back to it adds no impl.
    cx.rpitit_memo.borrow_mut().insert(rpitit, None);
    let why = rpitit_owes(cx, rpitit);
    match &why {
        Ok(found) => cx.rpitit_memo.borrow_mut().insert(rpitit, found.clone()),
        Err(_) => cx.rpitit_memo.borrow_mut().remove(&rpitit),
    };
    why
}

/// The futures of the provided body and of every impl of the method (rpitit_owes_nothing).
fn rpitit_owes<'tcx>(cx: &Cx<'_, 'tcx>, rpitit: DefId) -> Res<Option<String>> {
    let tcx = cx.tcx;
    let Some(ty::ImplTraitInTraitData::Trait {
        fn_def_id,
        opaque_def_id,
    }) = tcx.opt_rpitit_info(rpitit)
    else {
        return Ok(Some(format!(
            "{} is no hidden result type of a trait method",
            tcx.def_path_str(rpitit)
        )));
    };
    let mut futures: Vec<(DefId, Ty<'tcx>)> = Vec::new();
    if tcx.defaultness(fn_def_id).has_value() {
        let args = ty::GenericArgs::identity_for_item(tcx, opaque_def_id);
        let Some(h) = opaque_hidden(cx, opaque_def_id, args) else {
            return Ok(Some(format!(
                "the hidden type of the provided body of {} is not known here",
                tcx.def_path_str(fn_def_id)
            )));
        };
        futures.push((fn_def_id, h));
    }
    for imp in tcx.all_impls(tcx.parent(fn_def_id)) {
        let Some(&item) = tcx.impl_item_implementor_ids(imp).get(&fn_def_id) else {
            continue;
        };
        let sig = tcx.instantiate_bound_regions_with_erased(
            tcx.fn_sig(item).instantiate_identity().skip_normalization(),
        );
        futures.push((item, sig.output()));
    }
    for (owner, fut) in futures {
        if let Some(why) = future_owes(cx, owner, fut)? {
            return Ok(Some(format!(
                "{} ({}) returns {why}",
                tcx.def_path_str(owner),
                cx.loc(tcx.def_span(owner))
            )));
        }
    }
    Ok(None)
}

/// Why a future of type ty, which the function owner returns, may owe something once its poll
/// panicked (rpitit_owes_nothing), or None.
fn future_owes<'tcx>(cx: &Cx<'_, 'tcx>, owner: DefId, ty: Ty<'tcx>) -> Res<Option<String>> {
    let tcx = cx.tcx;
    let span = tcx.def_span(owner);
    let mut t = cx.future_peel(ty, span)?;
    for _ in 0..8 {
        let ty::Alias(_, alias) = t.kind() else { break };
        let ty::AliasTyKind::Opaque { def_id } = alias.kind else {
            break;
        };
        let Some(h) = opaque_hidden(cx, def_id, alias.args) else {
            return Ok(Some(format!(
                "a future whose hidden type {t} is not known here"
            )));
        };
        t = cx.future_peel(h, span)?;
    }
    match t.kind() {
        ty::Coroutine(..) => Ok(None),
        ty::Alias(_, alias) => match alias.kind {
            ty::AliasTyKind::Projection { def_id } if tcx.is_impl_trait_in_trait(def_id) => {
                Ok(rpitit_owes_nothing(cx, def_id)?
                    .map(|why| format!("the future of another trait method, and {why}")))
            }
            _ => Ok(Some(format!(
                "a future of type {t}, which is not known here"
            ))),
        },
        ty::Adt(..)
            if !crate::drops::runs_code(
                cx,
                ty::TypingEnv::non_body_analysis(tcx, owner),
                t,
                0,
            )? =>
        {
            Ok(None)
        }
        ty::Adt(..) => Ok(Some(format!(
            "a future of type {t}, a data type whose drop runs code"
        ))),
        _ => Ok(Some(format!(
            "a future of type {t}, which is no coroutine and no data type"
        ))),
    }
}

/// The position in front of statement at, or in front of the unwind marker that comes right
/// before it: code put in front of a statement goes in front of its marker, which must stay
/// next to the statement (emit_body.rs).
fn before_marker(body: &Body<'_>, at: (usize, usize)) -> (usize, usize) {
    let (x, i) = at;
    match i.checked_sub(1).map(|j| &body.blocks[x].stmts[j].kind) {
        Some(StmtKind::Unwind(..)) => (x, i - 1),
        _ => at,
    }
}

/// A statement that can panic in the model: a call, an await, an assert, and an operation in M
/// that a pass made of a call or a checked operation.
pub(crate) fn can_panic(s: &Stmt<'_>) -> bool {
    matches!(
        &s.kind,
        StmtKind::Call { .. }
            | StmtKind::Await { .. }
            | StmtKind::Assert { .. }
            | StmtKind::Assign(
                _,
                Rv::Checked(..)
                    | Rv::DropGlue(_)
                    | Rv::DropGlueIf(..)
                    | Rv::Row(..)
                    | Rv::Apply(..)
                    | Rv::Finish(_)
            )
    )
}

impl<'a, 'b, 'tcx> Gen<'a, 'b, 'tcx> {
    /// The unwind edges of the body (ir.rs StmtKind::Unwind). A built call or assert whose
    /// unwind edge leads to a cleanup chain gets a marker in front of the statement it became,
    /// with the leaves of the chain that run code. A body that runs lent drops (runs_lent) marks
    /// every call and assert that can unwind, also one whose edge leaves the frame at once: the
    /// marker of each holds the lent entries after its own leaves (emit_body.rs). An await whose
    /// future takes this body's drops as its lent gets none (lent_await), and neither does a
    /// call that hands them to its callee (sync_lent_site). A call is the first statement of
    /// the IR end block with the call's span that can panic: a call, an await, or an operation
    /// in M that a pass made of it. A call that a pass made into a pure operation cannot panic
    /// in the model, and a call of core::panicking ends its block in a panic. An assert is the
    /// assert or the checked operation of the block. The drops of a built Drop get theirs where
    /// they are elaborated (expand). The write-backs after a call carry its span and come after
    /// it.
    ///
    /// ```text
    ///  bb3: _5 = boom() -> [return: bb4, unwind: bb9]     Unwind [drop_glue b, drop_glue a]
    ///  bb9: drop(_b)  bb10: drop(_a)  bb11: resume        let _5 <- boom ()
    /// ```
    fn unwinds(&mut self, body: &mut Body<'tcx>, reach: &BTreeSet<usize>) -> Res<()> {
        use rustc_middle::mir::{BasicBlock, TerminatorKind, UnwindAction};
        if !self.unwind {
            // A closure that takes lent over its &mut arguments and whose unwind edges are not
            // generated runs that lent nowhere: exact only when it cannot unwind.
            if body.env.is_some() && crate::fnstate::closure_takes_arg_lent(body.def_id) {
                let local = body.def_id.as_local().ok_or("a body of another crate")?;
                let steal = self.cx.tcx.mir_built(local);
                let kept;
                let guard;
                let built: &rustc_middle::mir::Body<'tcx> = if steal.is_stolen() {
                    kept = self.kept_built(body)?;
                    &kept
                } else {
                    guard = steal.borrow();
                    &guard
                };
                for blk in built.basic_blocks.iter() {
                    let term = blk.terminator();
                    if matches!(
                        term.kind.unwind(),
                        Some(UnwindAction::Cleanup(_) | UnwindAction::Continue)
                    ) {
                        return self.err(term.source_info.span.source_callsite(), "this closure goes to a parameter whose callable takes the drops of its caller's unwind edge as lent over its &mut arguments (fnstate.rs arg_lent), it can unwind here, and unwind_edges does not select its body, so it would not run them where it panics");
                    }
                }
            }
            return Ok(());
        }
        let lends = self.runs_lent(body);
        let local = body.def_id.as_local().ok_or("a body of another crate")?;
        let steal = self.cx.tcx.mir_built(local);
        let mut sites: Vec<(usize, usize, usize, rustc_span::Span)> = Vec::new();
        {
            let guard;
            let kept;
            let built: &rustc_middle::mir::Body<'tcx> = if steal.is_stolen() {
                kept = self.kept_built(body)?;
                &kept
            } else {
                guard = steal.borrow();
                &guard
            };
            for &x in reach {
                let Some((b, _, None)) = self.origin.get(x).copied().flatten() else {
                    continue;
                };
                if b >= built.basic_blocks.len() {
                    continue;
                }
                let term = built.basic_blocks[BasicBlock::from_usize(b)].terminator();
                let edge = match &term.kind {
                    TerminatorKind::Call { unwind, .. } | TerminatorKind::Assert { unwind, .. } => {
                        match unwind {
                            UnwindAction::Cleanup(_) => self.table.unwinds.contains_key(&b),
                            UnwindAction::Continue => lends,
                            _ => false,
                        }
                    }
                    _ => false,
                };
                if !edge {
                    continue;
                }
                let stmts = &body.blocks[x].stmts;
                let at = match &term.kind {
                    TerminatorKind::Call { .. } if matches!(body.blocks[x].term, Term::Panic) => {
                        Some(stmts.len())
                    }
                    TerminatorKind::Call { .. } => stmts
                        .iter()
                        .position(|s| s.span == term.source_info.span && can_panic(s)),
                    TerminatorKind::Assert { .. } => stmts.iter().rposition(|s| {
                        matches!(
                            &s.kind,
                            StmtKind::Assert { .. } | StmtKind::Assign(_, Rv::Checked(..))
                        )
                    }),
                    _ => None,
                };
                if let Some(i) = at {
                    sites.push((x, i, b, term.source_info.span));
                }
            }
        }
        // The last site first: a marker shifts the statements after it.
        sites.sort_by(|p, q| (q.0, q.1).cmp(&(p.0, p.1)));
        for (x, i, b, span) in sites {
            let chain = self.table.unwinds.get(&b).cloned().unwrap_or_default();
            let skip = match body.blocks[x].stmts.get(i).map(|s| &s.kind) {
                Some(StmtKind::Await { fut, .. }) => {
                    self.awaitee_owes_nothing(body, *fut, span)?;
                    Some(crate::drops2::canon(body, fut))
                }
                _ => None,
            };
            let leaves = self.chain_leaves(body, &chain, skip.as_deref(), BTreeMap::new(), span)?;
            if skip.is_some() && self.lent_await(body, x, i, &leaves, span)? {
                continue;
            }
            if self.sync_lent_site(body, x, i, &leaves, span)? {
                continue;
            }
            if leaves.is_empty() && !lends {
                continue;
            }
            self.written_check(body, x, i, &leaves, span)?;
            self.mark(body, x, i, leaves, &chain, span)?;
        }
        Ok(())
    }

    /// The locals that the statement at (x, i) writes back: what a call or an await returns
    /// after its result, and the places the write-backs right after it fill (borrows.rs).
    fn written_by(&self, body: &Body<'tcx>, x: usize, i: usize) -> BTreeSet<Local> {
        let stmts = &body.blocks[x].stmts;
        let Some(s) = stmts.get(i) else {
            return BTreeSet::new();
        };
        let mut written: BTreeSet<Local> = match &s.kind {
            StmtKind::Call { outs, .. } | StmtKind::Await { outs, .. } => {
                outs.iter().copied().collect()
            }
            _ => BTreeSet::new(),
        };
        for t in stmts.iter().skip(i + 1).take_while(|t| t.span == s.span) {
            if let StmtKind::Assign(p, _) = &t.kind {
                written.insert(p.local);
            }
        }
        written
    }

    /// The locals that hold the values of the lent of this body: a capture, or the cursor
    /// that took it over and the function from the cursor's window to it (ir.rs cursor_of).
    fn cap_roots(&self, body: &Body<'tcx>) -> Vec<Local> {
        let caps = body
            .lent
            .as_ref()
            .map(|l| l.caps.clone())
            .unwrap_or_default();
        caps.iter()
            .flat_map(|c| match body.cursor_of.get(c) {
                Some((cursor, w)) => vec![*cursor, *w],
                None => vec![*c],
            })
            .collect()
    }

    /// True when the call at (x, i) hands the leaves of its unwind edge to its callee as lent
    /// (ir.rs LentSite): the leaves read a value the call writes back, or this body runs lent
    /// and the call writes back what the lent reads, and the callee takes lent
    /// (takes_sync_lent). The callee runs them at each of its unwind edges on the values as it
    /// left them, which Rust drops next. The call gets no marker then. A trait method whose
    /// impl rustc resolves to a function of this crate becomes a call of that function. A call
    /// through the callable of this body (fnstate.rs) hands them to the callable, whose function
    /// takes lent at any state (Std/FnState.lean FnSt.run).
    ///
    /// ```text
    ///  let mut s; put(&mut s)        edge of the call: drop s
    ///  lent site                     put s (lent := [fun s' => drop s'])  and no marker
    ///  put: s.d = ..; boom()         edge of boom: own leaves ++ lent on s as put left it
    ///  let k = ..; make()            FnSt.run make () (lent := [fun m => drop k, fun m => drop m])
    /// ```
    fn sync_lent_site(
        &mut self,
        body: &mut Body<'tcx>,
        x: usize,
        i: usize,
        leaves: &[Leaf<'tcx>],
        span: rustc_span::Span,
    ) -> Res<bool> {
        let cx = self.cx;
        let tcx = cx.tcx;
        // A block that ends in a panic has its marker after its last statement.
        let Some(StmtKind::Call {
            dest,
            func,
            args,
            outs,
            mut_generic,
            lend,
            extra,
            handle_wb,
            of_fn,
        }) = body.blocks[x].stmts.get(i).map(|s| &s.kind)
        else {
            return Ok(false);
        };
        let through = body
            .lend_param
            .is_some_and(|p| crate::fnstate::calls_through(tcx, func, args, p));
        // A callable whose Lean value takes lent over its &mut arguments (fnstate.rs arg_lent).
        let valued = !through
            && body
                .arg_lent
                .iter()
                .any(|p| crate::fnstate::calls_through(tcx, func, args, *p));
        let callee = match func {
            Callee::Fn(def, gargs) if !through && !valued => Some((*def, *gargs)),
            _ => None,
        };
        if callee.is_none() && !through && !valued {
            return Ok(false);
        }
        // A closure that keeps a mutable borrow goes to a root as its callable with state, and
        // comes back as the root left it, with the root's lent (sync_lent_refusal).
        let threaded = match callee {
            Some((def, _)) if *lend => match lent_model(cx, def) {
                Some(k) => Some(k),
                None => crate::captures::root_lend_param(cx, def)?,
            },
            _ => None,
        };
        // A closure without state runs the lent around its call (Std/FnState.lean ofFn1).
        let handed = match threaded
            .and_then(|k| args.get(k))
            .map(|a| body.operand_ty(tcx, a).kind())
        {
            Some(ty::Closure(c, _)) if !*of_fn => Some(*c),
            _ => None,
        };
        let passes = match threaded {
            Some(k) => extra[..] == [k],
            None => !*lend && extra.is_empty(),
        };
        let plain = !*mut_generic && passes && !*handle_wb;
        let (dest, outs) = (*dest, outs.clone());
        let written = self.written_by(body, x, i);
        let affected = leaves.iter().any(|l| {
            std::iter::once(l.place.local)
                .chain(l.tested.iter().map(|t| t.1.local))
                .any(|r| written.contains(&r))
        });
        let relend =
            self.runs_lent(body) && self.cap_roots(body).iter().any(|c| written.contains(c));
        if !affected && !relend {
            return Ok(false);
        }
        // The function the call runs: the callable, the callee, the impl of this crate that
        // rustc chose for a trait method, or a trait method whose class field takes lent
        // (LENT_METHODS).
        let target = match callee {
            None => None,
            Some((def, gargs)) => {
                let path = crate::names::path(tcx, def)
                    .ok()
                    .map(|p| crate::names::rust_path(&p));
                if path
                    .as_deref()
                    .is_some_and(|c| UNWIND_UNCHANGED.iter().any(|(p, _)| *p == c))
                {
                    return Ok(false);
                }
                let found = if takes_sync_lent(cx, def)? || (*lend && lent_model(cx, def).is_some())
                {
                    Some((def, gargs))
                } else if tcx.trait_of_assoc(def).is_some_and(|t| !tcx.is_fn_trait(t)) {
                    let local = match ty::Instance::try_resolve(tcx, self.tenv, def, gargs) {
                        Ok(Some(inst)) => match inst.def {
                            ty::InstanceKind::Item(item)
                                if item != def && takes_sync_lent(cx, item)? =>
                            {
                                Some((item, inst.args))
                            }
                            _ => None,
                        },
                        _ => None,
                    };
                    local.or_else(|| lent_method(cx, def).map(|_| (def, gargs)))
                } else {
                    None
                };
                let Some(found) = found else { return Ok(false) };
                Some(found)
            }
        };
        if relend && self.region_live(body, x, i) {
            return self.err(span, "this call hands the drops this body was lent on to the callee, and a region of UninitSlice::new borrows one of the values they read here: the entries would miss the bytes written there");
        }
        if !plain {
            return self.err(span, "the callee takes the drops of this body as its lent, and this call passes a borrow through a type parameter or a value that keeps a borrow, whose new value the lent does not take");
        }
        // The arguments a callable borrows by &mut come back after its state (FnSt.run'), and
        // its lent is a function of the callable alone.
        if through && outs.len() != 1 {
            return self.err(span, "a cleanup of this call reads a value the call writes back, and the callable it calls borrows an argument by &mut: the drops it takes as lent see the callable alone");
        }
        let Some(made) = dest.as_local() else {
            return self.err(span, "the callee takes the drops of this body as its lent, and the call writes its result into a part of a value: the lent is named after the local the call writes");
        };
        if body.lent_sites.contains_key(&made) {
            return self.err(
                span,
                "two sites that hand their drops to the callee write the same local",
            );
        }
        // The guards are computed in front of the call: none may read what the call writes back.
        for l in leaves {
            let payload = l
                .place
                .projection
                .iter()
                .any(|e| matches!(e, PlaceElem::Downcast(..)));
            if l.tested.iter().any(|t| written.contains(&t.1.local))
                || (payload && written.contains(&l.place.local))
            {
                return self.err(span, "a cleanup of this call tests the variant of a value that the callee borrows by &mut");
            }
        }
        let group = self.group(body, x, i);
        let replay: Vec<Stmt<'tcx>> = group
            .iter()
            .map(|j| body.blocks[x].stmts[*j].clone())
            .collect();
        let mut needs = Vec::new();
        for l in leaves {
            let mut roots = vec![l.place.local];
            roots.extend(l.tested.iter().map(|t| t.1.local));
            needs.push(needed(&replay, &roots));
        }
        let cap_needs = needed(&replay, &self.cap_roots(body));
        let (entries, guarded) = self.entries(body, leaves.to_vec(), span)?;
        if let (Some((item, item_args)), Some((def, _))) = (target, callee) {
            if item != def {
                if let StmtKind::Call { func, .. } = &mut body.blocks[x].stmts[i].kind {
                    *func = Callee::Fn(item, item_args);
                }
            }
        }
        body.lent_sites.insert(
            made,
            LentSite {
                fut: None,
                outs,
                drops: entries,
                replay,
                needs,
                cap_needs,
            },
        );
        // The closure gets these drops, which may read the place it borrows (fnstate.rs).
        if let Some(c) = handed {
            crate::fnstate::hand_lent(c);
        }
        if !guarded.is_empty() {
            self.site_guards.push((made, guarded));
        }
        Ok(true)
    }

    /// Checks that the future the await polls owes nothing once its poll panicked, so the
    /// unwind edge of the await may leave it out (chain_leaves skip): a computation in M (a
    /// coroutine or an impl Future, whose own unwind runs inside it and which drops nothing
    /// after), a data type with a generated poll, which hands back its state at a panic so that
    /// the loop of the await drops it as the first entry of the unwind (poll.rs hands_back,
    /// Core ofPollStep), a model of AWAIT_HANDS_BACK, or the future of a trait method whose
    /// every impl owes nothing (rpitit_owes_nothing). Another model panics with the future as
    /// it left it, which Rust drops on this edge and the model would drop nowhere: refused,
    /// located. The classes are those of the await head (emit_body.rs, the Await arm).
    fn awaitee_owes_nothing(
        &self,
        body: &Body<'tcx>,
        fut: Place<'tcx>,
        span: rustc_span::Span,
    ) -> Res<()> {
        let cx = self.cx;
        let tcx = cx.tcx;
        // The tuple of a select! (select.rs): Core's Future.selectAll hands back the tuple at a
        // panic of a branch's poll and its loop drops it as one entry of the unwind. Each branch
        // is a computation or a data type with a generated poll (emit_expr.rs select_term).
        if fut.projection.is_empty() && body.selects.contains_key(&fut.local) {
            return Ok(());
        }
        let ty = body.place_ty(tcx, fut).ty;
        if !crate::drops::runs_code(cx, self.tenv, ty, 0)? {
            return Ok(());
        }
        let mut fty = cx.future_peel(ty, span)?;
        if crate::dynfut::stored(cx, fty) {
            return self.err(span, "the awaited future is a stored future (dynfut.rs), and what it owes once its poll panicked is not modelled: Rust drops it as it left it on the unwind edge of this await");
        }
        if matches!(fty.kind(), ty::Dynamic(..)) {
            return self.err(span, format!("the awaited future is a trait object {fty}, and what it owes once its poll panicked is not known here: Rust drops it as it left it on the unwind edge of this await"));
        }
        // An impl Future whose hidden type is a data type is a computation that runs the poll
        // of that type (poll.rs returned_future): it owes what that poll leaves at a panic.
        for _ in 0..8 {
            let ty::Alias(_, alias) = fty.kind() else {
                break;
            };
            let ty::AliasTyKind::Opaque { def_id } = alias.kind else {
                break;
            };
            let Some(h) = opaque_hidden(cx, def_id, alias.args) else {
                return self.err(span, format!("the hidden type of the awaited future {fty} is not known here, so neither is what it owes once its poll panicked"));
            };
            if matches!(h.kind(), ty::Coroutine(..)) {
                return Ok(());
            }
            fty = cx.future_peel(h, span)?;
        }
        // The future of a trait method at a type this body does not know owes what the future
        // of every impl of the method owes (rpitit_owes_nothing).
        if let ty::Alias(_, alias) = fty.kind() {
            if let ty::AliasTyKind::Projection { def_id } = alias.kind {
                if tcx.is_impl_trait_in_trait(def_id) {
                    return match rpitit_owes_nothing(cx, def_id)? {
                        None => Ok(()),
                        Some(why) => self.err(span, format!("the awaited future {fty} is the future of a trait method at a type this body does not know, which the translation writes as a computation that owes nothing once its poll panicked, and {why}: Rust drops that future on the unwind edge of this await as its poll left it")),
                    };
                }
            }
        }
        let own = body.locals[fut.local.as_usize()].lean_ty.is_some() && fut.projection.is_empty();
        if !matches!(fty.kind(), ty::Adt(..) | ty::Alias(..))
            && (own || cx.future_output(fty).is_some())
        {
            return Ok(());
        }
        let ty::Adt(adt, _) = fty.kind() else {
            return self.err(span, format!("the awaited future {fty} is no coroutine and no data type with a known await, so what it owes once its poll panicked is not known here"));
        };
        if crate::poll::rule_impl(cx, self.tenv, fty)?.is_some() {
            return Ok(());
        }
        let name = format!("{}.await", cx.lean_name(adt.did())?);
        if AWAIT_HANDS_BACK.iter().any(|(n, _)| *n == name) {
            return Ok(());
        }
        self.err(span, format!("the await model {name} is not known to owe nothing once its poll panicked (AWAIT_HANDS_BACK): Rust drops the future as it left it on the unwind edge of this await, and the model would drop it nowhere"))
    }

    /// True when the body runs, at each of its unwind edges, the drops that its lender lent it
    /// (ir.rs LentParam): a coroutine that borrows values by &mut, in a body that unwind_edges
    /// selects. Its lender's frame drops those values after this frame, as this frame left them.
    fn runs_lent(&self, body: &Body<'tcx>) -> bool {
        self.unwind && body.lent.as_ref().is_some_and(|l| !l.caps.is_empty())
    }

    /// True when the future that the await at (x, i) polls takes the drops of this body as its
    /// lent (plan): it runs them at each of its own unwind edges on the values as it left them,
    /// so the unwind edge of the await owes nothing more. The leaves of the edge must be the
    /// leaves of the lent, and unwind_edges must select the future's coroutine.
    ///
    /// ```text
    ///  lender: let mut s; change(&mut s).await       edge of the await: drop s     (lent instead)
    ///  change: s.d = ..; boom()                       edge of boom: own leaves ++ lent on s
    /// ```
    fn lent_await(
        &mut self,
        body: &mut Body<'tcx>,
        x: usize,
        i: usize,
        leaves: &[Leaf<'tcx>],
        span: rustc_span::Span,
    ) -> Res<bool> {
        use rustc_middle::mir::AggregateKind;
        let plan = self.plan(body, x, i)?;
        let Some(lent) = &plan.lent else {
            return Ok(false);
        };
        let cx = self.cx;
        let coroutine = match &body.blocks[lent.made_at.0].stmts[lent.made_at.1].kind {
            StmtKind::Call {
                func: Callee::Fn(def, _),
                ..
            } => crate::drops::returned_coroutine(cx, *def)
                .or_else(|| future_coroutine(cx, *def))
                .map(|c| c.0),
            StmtKind::Assign(_, Rv::Mir(Rvalue::Aggregate(kind, _))) => match **kind {
                AggregateKind::Coroutine(c, _) => Some(c),
                _ => None,
            },
            _ => None,
        };
        let root = coroutine.map(|c| cx.tcx.typeck_root_def_id(c));
        let selected = root
            .and_then(|r| crate::names::path(cx.tcx, r).ok())
            .is_some_and(|p| {
                crate::config::any_glob(&cx.cfg.unwind_edges, &crate::names::rust_path(&p))
            });
        if !selected {
            return self.err(span, "the awaited future takes the drops of this body as its lent, and unwind_edges does not select its body, so it would not run them where it panics");
        }
        // The edge and the yield of the await see the same locals. A leaf of the edge under a drop
        // flag that the drop path of the yield leaves out is dead there: rustc elaborates that
        // path knowing the place is moved, and the shared cleanup block tests the flag.
        let names = |ls: &[Leaf<'tcx>]| {
            ls.iter()
                .map(|l| format!("{:?}", l.place))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let mut same = true;
        let mut lent_leaves = plan.leaves.iter().peekable();
        for l in leaves {
            if lent_leaves.peek().is_some_and(|p| p.place == l.place) {
                lent_leaves.next();
            } else if !l.lits.iter().any(|t| matches!(t, Lit::Flag(..))) {
                same = false;
            }
        }
        if !same || lent_leaves.next().is_some() {
            return self.err(span, format!("the unwind edge of this await drops [{}], and the drops this body lends the awaited future are [{}]: the future runs its lent where it panics, so the two must be the same", names(leaves), names(&plan.leaves)));
        }
        Ok(true)
    }

    /// The leaves of a cleanup chain in the flag state env, without the drop of the place skip:
    /// the future an await polls, which owes nothing after it panicked when it is a coroutine,
    /// and whose model runs its own drop otherwise.
    fn chain_leaves(
        &self,
        body: &Body<'tcx>,
        chain: &[usize],
        skip: Option<&str>,
        mut env: BTreeMap<u32, bool>,
        span: rustc_span::Span,
    ) -> Res<Vec<Leaf<'tcx>>> {
        let mut out = Vec::new();
        // The places that a drop and replace refilled on the chain, with the new value.
        let mut moved: Vec<(String, String)> = Vec::new();
        for c in chain {
            let (before, after) = self.table.sets.get(c).cloned().unwrap_or_default();
            for (_, f, v) in before {
                env.insert(f, v);
            }
            for (dst, src) in self.table.moves.get(c).into_iter().flatten() {
                moved.retain(|(d, _)| !crate::drops2::within(d, dst));
                moved.push((dst.clone(), src.clone()));
            }
            if let Some((pb, steps)) = self.table.cleanups.get(c) {
                // A drop of a refilled place drops the value moved in: the old one is the value
                // whose drop panicked.
                let hit = moved.iter().find(|(d, _)| {
                    d == "?" || crate::drops2::within(pb, d) || crate::drops2::within(d, pb)
                });
                let whole_env = |p: &str| body.env.is_some() && (p == "1" || p == "1*");
                let (key, steps) = match hit {
                    None => (pb.clone(), steps.clone()),
                    Some((d, s)) if d != "?" && s != "?" && crate::drops2::within(pb, d) => {
                        (format!("{s}{}", &pb[d.len()..]), rekey(steps, d, s))
                    }
                    // A drop of a value that holds the refilled part: mark drops a holder with the
                    // new part in place of the value (local_refills).
                    Some((d, s))
                        if d != "?"
                            && s != "?"
                            && crate::drops2::within(d, pb)
                            && !whole_env(pb) =>
                    {
                        (pb.clone(), steps.clone())
                    }
                    Some(_) => {
                        // Refused only when the drop runs code: a quiet one drops nothing.
                        let at = if body.env.is_some() && (pb == "1" || pb == "1*") {
                            Place::from(Local::from_usize(1))
                        } else {
                            self.place(body, pb, None, span)?
                        };
                        let mut probe = Vec::new();
                        self.collect(
                            body,
                            steps,
                            &(pb.clone(), at),
                            env.clone(),
                            &[],
                            false,
                            &mut probe,
                            span,
                        )?;
                        if !probe.is_empty() {
                            return self.err(span, format!("the unwind edge drops _{pb} after its cleanup block moves into it a value that the table of rustc's drops does not name"));
                        }
                        (pb.clone(), steps.clone())
                    }
                };
                // The drop of the whole environment names its captures one by one (leaf_keys).
                let whole_env = body.env.is_some() && (key == "1" || key == "1*");
                let at = if whole_env {
                    Place::from(Local::from_usize(1))
                } else {
                    self.place(body, &key, None, span)?
                };
                let base = (key.clone(), at);
                let mut found = Vec::new();
                let ends = self.collect(
                    body,
                    &steps,
                    &base,
                    env.clone(),
                    &[],
                    skip == Some(key.as_str()),
                    &mut found,
                    span,
                )?;
                out.extend(found);
                let first = ends.first().cloned().unwrap_or_default();
                env = first
                    .into_iter()
                    .filter(|(k, v)| ends.iter().all(|e| e.get(k) == Some(v)))
                    .collect();
            }
            for (f, v) in after {
                env.insert(f, v);
            }
        }
        Ok(out)
    }

    /// A leaf of the unwind edge of statement i of block x must not read a value the statement
    /// writes back: the new value of a place a call or an await borrows by &mut comes back only
    /// when it returns, and Rust drops the value as the callee left it. A callee that takes
    /// lent gets such leaves (sync_lent_site), and a function of UNWIND_UNCHANGED leaves them
    /// as they were.
    fn written_check(
        &self,
        body: &Body<'tcx>,
        x: usize,
        i: usize,
        leaves: &[Leaf<'tcx>],
        span: rustc_span::Span,
    ) -> Res<()> {
        let stmts = &body.blocks[x].stmts;
        let Some(s) = stmts.get(i) else { return Ok(()) };
        let callee = match &s.kind {
            StmtKind::Call {
                func: Callee::Fn(def, _),
                ..
            } => crate::names::path(self.cx.tcx, *def)
                .ok()
                .map(|p| crate::names::rust_path(&p)),
            _ => None,
        };
        if callee
            .as_deref()
            .is_some_and(|c| UNWIND_UNCHANGED.iter().any(|(p, _)| *p == c))
        {
            return Ok(());
        }
        // A poll, and a function whose model hands back what it borrows, come back with the
        // values as they left them, which are written back before the check that panics
        // (emit_body.rs): the leaves read them as Rust drops them.
        if let StmtKind::Call {
            func: Callee::Fn(def, _),
            ..
        } = &s.kind
        {
            if crate::poll::polls_out(self.cx.tcx, *def)
                || crate::poll::hand_back_model(self.cx, *def)?.is_some()
            {
                return Ok(());
            }
        }
        let written = self.written_by(body, x, i);
        // Why the callee does not take the leaves as its lent instead.
        let why = match &s.kind {
            StmtKind::Call { func: Callee::Fn(def, _), .. } if self.cx.tcx.trait_of_assoc(*def).is_some() => ", and it is a method of a trait whose impl rustc does not resolve to a function of this crate that takes them as its lent, and whose class field takes no lent (LENT_METHODS)".to_string(),
            StmtKind::Call { func: Callee::Fn(def, _), .. } => sync_lent_refusal(self.cx, *def)?.map(|w| format!(", and it cannot take them as its lent: {w}")).unwrap_or_default(),
            StmtKind::Call { func: Callee::Value(_), .. } => ", and it is called through a value whose Lean type takes no lent: only a callable parameter of a lent giver and a closure its caller hands there take lent over their &mut arguments (fnstate.rs arg_lent_params)".to_string(),
            _ => String::new(),
        };
        for l in leaves {
            let reads: Vec<Local> = std::iter::once(l.place.local)
                .chain(l.tested.iter().map(|t| t.1.local))
                .collect();
            if reads.iter().any(|r| written.contains(r)) {
                let ty = body.place_ty(self.cx.tcx, l.place).ty;
                let what = callee.as_deref().unwrap_or("this call");
                return self.err(span, format!("a panic that unwinds out of {what} drops a value of type {ty} that the call borrows by &mut: Rust drops it as the callee left it, and the model has its value from before the call{why}"));
            }
        }
        // The lent entries read the captures, or the cursor that took one over (lent_apply).
        if self.runs_lent(body) {
            if let Some(c) = self.cap_roots(body).iter().find(|c| written.contains(c)) {
                let ty = body.locals[c.as_usize()].ty;
                let what = callee.as_deref().unwrap_or("this call");
                return self.err(span, format!("a panic that unwinds out of {what} runs the drops this body was lent on a value of type {ty} that the call borrows by &mut: Rust drops it as the callee left it, and the model has its value from before the call{why}"));
            }
        }
        Ok(())
    }

    /// The places of the cleanup chain that its cleanup blocks refill, each with the value they
    /// move in, as the chain leaves them: a drop and replace whose drop panicked moves the new
    /// value in before the unwind goes on (chain_leaves).
    fn chain_refills(&self, chain: &[usize]) -> Vec<(String, String)> {
        let mut moved: Vec<(String, String)> = Vec::new();
        for c in chain {
            for (dst, src) in self.table.moves.get(c).into_iter().flatten() {
                moved.retain(|(d, _)| !crate::drops2::within(d, dst));
                moved.push((dst.clone(), src.clone()));
            }
        }
        moved
    }

    /// The value of each capture of the lent of this body as the cleanup chain leaves it, when
    /// a cleanup block of the chain refills a part of it: a holder local, computed in front of
    /// statement i of block x, with each refill written into it. The lent entries of the marker
    /// read the holder (ir.rs StmtKind::Unwind).
    ///
    /// ```text
    ///  s.d = new                  h := *s                      (holder, before the drop)
    ///                             h.d := new
    ///  drop(s.d) -> unwind: bbU   M.unwinding (lent.map fun e => e h) (drop s.d)
    ///  bbU: s.d = move new        Rust's lender drops s with the new d
    /// ```
    fn refill_holders(
        &mut self,
        body: &mut Body<'tcx>,
        x: usize,
        i: usize,
        chain: &[usize],
        span: rustc_span::Span,
    ) -> Res<Vec<(Local, Local)>> {
        let tcx = self.cx.tcx;
        let caps = body
            .lent
            .as_ref()
            .map(|l| l.caps.clone())
            .unwrap_or_default();
        let mut holders: Vec<(Local, Local)> = Vec::new();
        let mut code = Vec::new();
        let unnamed = "a cleanup block of this unwind edge moves a value that the table of rustc's drops does not name, and this body runs the drops it was lent on the values it borrows";
        for (dst, src) in self.chain_refills(chain) {
            if dst == "?" {
                return self.err(span, unnamed);
            }
            let (to, steps) = self.refill_target(body, &dst, span)?;
            let dst = self.table.through_refs(&dst);
            if !caps.contains(&to.local) {
                // A place behind a reference the table cannot follow may be a part of what
                // this body borrows.
                let behind = to
                    .projection
                    .first()
                    .is_some_and(|e| matches!(e, PlaceElem::Deref))
                    && (body.locals[to.local.as_usize()].ty.is_ref()
                        || body.locals[to.local.as_usize()].ty.is_raw_ptr());
                if behind {
                    return self.err(span, format!("a cleanup block of this unwind edge refills _{dst}, behind a reference that the table of rustc's drops does not follow to a value this body borrows, and this body runs the drops it was lent on those values"));
                }
                continue;
            }
            if src == "?" {
                return self.err(span, unnamed);
            }
            if body.cursor_of.contains_key(&to.local) {
                return self.err(span, "a cleanup block of this unwind edge refills a part of a slice that a cursor took over, and this body runs the drops it was lent on it");
            }
            let [PlaceElem::Deref, rest @ ..] = &to.projection[..] else {
                return self.err(span, format!("a cleanup block of this unwind edge refills _{dst}, which is no part of the value the capture borrows"));
            };
            let h = match holders.iter().find(|(c, _)| *c == to.local) {
                Some((_, h)) => *h,
                None => {
                    let whole = Place::from(to.local).project_deeper(&[PlaceElem::Deref], tcx);
                    let h = body.fresh(body.place_ty(tcx, whole).ty);
                    code.push(Stmt {
                        kind: StmtKind::Assign(Place::from(h), Rv::Use(Operand::Copy(whole))),
                        span,
                    });
                    holders.push((to.local, h));
                    h
                }
            };
            let from = self.place(body, &src, None, span)?;
            let (value, wbs) = self.refill_value(body, &steps, Operand::Copy(from), span);
            code.extend(wbs);
            code.push(Stmt {
                kind: StmtKind::Assign(Place::from(h).project_deeper(rest, tcx), Rv::Use(value)),
                span,
            });
        }
        let tail = body.blocks[x].stmts.split_off(i);
        body.blocks[x].stmts.extend(code);
        body.blocks[x].stmts.extend(tail);
        Ok(holders)
    }

    /// Where a refill of the table place dst lands: dst followed through the references that a
    /// call returned into an argument (body.ref_lents) or else through the reborrows of the
    /// body, to a place that no such reference stands in front of. The refill of the drop and
    /// replace that expand lowers starts at the IR place of that drop, which the borrows pass
    /// resolved on the paths that reach it. Any other starts at the references of the table.
    /// Each step is the place behind one reference that a call returned, the place the
    /// reference borrows and the local of its write-back (refill_value).
    ///
    /// ```text
    ///  r = deref_mut(&mut s)          (*r).1 -> s                 step ((*r).1, s, wb of r)
    ///  q = index_mut(&mut (*r).v)     (*q) -> (*r).v -> s         two steps
    ///  r = &mut x                     (*r).1 -> x.1               no step
    ///  r = &mut x on two paths        (*r).1 -> x.1               no step, the drop's IR place
    /// ```
    fn refill_target(
        &self,
        body: &Body<'tcx>,
        dst: &str,
        span: rustc_span::Span,
    ) -> Res<(Place<'tcx>, Vec<(Place<'tcx>, Place<'tcx>, Local)>)> {
        // The IR place of the drop comes first, then a reference the borrows pass knows: the
        // table follows a reference moved out of a carrier (Some(r)) to the carrier, which
        // holds no write-back of its own.
        let dropped = self
            .dropping
            .as_ref()
            .filter(|(b, _)| crate::drops2::within(dst, b));
        let direct = self.place(body, dst, dropped, span)?;
        let known = direct.projection.first() == Some(&PlaceElem::Deref)
            && body.ref_lents.contains_key(&direct.local);
        let mut at = if dropped.is_some() || known {
            direct
        } else {
            self.place(body, &self.table.through_refs(dst), None, span)?
        };
        let mut steps = Vec::new();
        while at.projection.first() == Some(&PlaceElem::Deref) {
            let Some(lent) = body.ref_lents.get(&at.local) else {
                break;
            };
            let Some((target, wb)) = *lent else {
                return self.err(span, format!("a cleanup block of this unwind edge refills _{dst} through a reference that a call returned, whose write-back is not the same at each drop behind it"));
            };
            if crate::cells::content(self.cx, body.place_ty(self.cx.tcx, target).ty).is_some() {
                return self.err(span, format!("a cleanup block of this unwind edge refills _{dst} through a reference into the cell of a lock, an atomic or a RefCell: Rust moves the new value into the cell, and the model stores it there only on the path that does not panic"));
            }
            steps.push((at, target, wb));
            at = target;
        }
        self.refill_known(body, at, dst, span)?;
        Ok((at, steps))
    }

    /// Refuses a refill that lands behind a reference whose target neither the table (R, A)
    /// nor the borrows pass (ref_lents, the IR place of the drop) names, unless a parameter or
    /// a capture holds that reference: the caller owns what it borrows. The table writes a row
    /// only for a reference assigned once, so a reborrow that control flow picks has none
    /// outside the drop and replace that expand lowers, and a leaf of the chain may drop the
    /// owner it borrows.
    ///
    /// ```text
    ///  r = if b { &mut s.1 } else { &mut s.1 }     two assignments of r: no row
    ///  drop((*r)) -> unwind: bbU                    the refill lands in (*r)
    ///  bbU: (*r) = move new; drop(s)                s drops with the new part
    /// ```
    fn refill_known(
        &self,
        body: &Body<'tcx>,
        at: Place<'tcx>,
        dst: &str,
        span: rustc_span::Span,
    ) -> Res<()> {
        let tcx = self.cx.tcx;
        let Some(k) = at.projection.iter().position(|e| e == PlaceElem::Deref) else {
            return Ok(());
        };
        let front = Place::from(at.local).project_deeper(&at.projection[..k], tcx);
        let ty = body.place_ty(tcx, front).ty;
        let outside =
            (1..=body.arg_count).contains(&at.local.as_usize()) || body.caps.contains(&at.local);
        if outside || !(ty.is_ref() || ty.is_raw_ptr()) {
            return Ok(());
        }
        let name = body.locals[at.local.as_usize()]
            .name
            .clone()
            .unwrap_or_else(|| format!("_{}", at.local.as_usize()));
        let what = if k == 0 {
            format!("the reference {name}")
        } else {
            format!("a reference that {name} holds")
        };
        self.err(span, format!("a cleanup block of this unwind edge refills _{dst} through {what}, whose target the table of rustc's drops does not name (a reference assigned on more than one path, or held in a value): the new value may land in a value that a later drop of the chain drops"))
    }

    /// The value that the place refill_target ends at gets, from the value moved in at the
    /// first step, and the statements that compute it in front of the marker: at each step the
    /// referent with the part replaced, through the write-back of the reference. They read the
    /// values as they are in front of the drop, with the old part still in place.
    fn refill_value(
        &self,
        body: &mut Body<'tcx>,
        steps: &[(Place<'tcx>, Place<'tcx>, Local)],
        value: Operand<'tcx>,
        span: rustc_span::Span,
    ) -> (Operand<'tcx>, Vec<Stmt<'tcx>>) {
        let tcx = self.cx.tcx;
        let mut value = value;
        let mut code = Vec::new();
        for (at, target, wb) in steps {
            let rest = &at.projection[1..];
            let referent = if rest.is_empty() {
                value
            } else {
                let whole = Place::from(at.local).project_deeper(&[PlaceElem::Deref], tcx);
                let h = body.fresh(body.place_ty(tcx, whole).ty);
                code.push(Stmt {
                    kind: StmtKind::Assign(Place::from(h), Rv::Use(Operand::Copy(whole))),
                    span,
                });
                code.push(Stmt {
                    kind: StmtKind::Assign(
                        Place::from(h).project_deeper(rest, tcx),
                        Rv::Use(value),
                    ),
                    span,
                });
                Operand::Copy(Place::from(h))
            };
            let n = body.fresh(body.place_ty(tcx, *target).ty);
            if target.projection.is_empty() {
                body.locals[n.as_usize()].lean_ty =
                    body.locals[target.local.as_usize()].lean_ty.clone();
            }
            code.push(Stmt {
                kind: StmtKind::Assign(
                    Place::from(n),
                    Rv::Apply(Operand::Copy(Place::from(*wb)), referent),
                ),
                span,
            });
            value = Operand::Copy(Place::from(n));
        }
        (value, code)
    }

    /// The leaves of the chain that drop a local of this body whose part a cleanup block of the
    /// chain refilled first (chain_leaves): Rust drops the local with the new part. The refill
    /// reaches the local through the references in front of the refilled place
    /// (refill_target). Each such leaf drops a holder instead, computed in front of statement i
    /// of block x with each refill written into it. The result is the number of statements put
    /// there.
    ///
    /// ```text
    ///  c.cached = Some(v)               h := c; h.cached := t      (holder, before the drop)
    ///  drop(c.cached) -> unwind: bbU    M.unwinding [drop h] (drop c.cached)
    ///  bbU: c.cached = move t; drop(c)
    ///
    ///  s.1 = Some(v), s a guard         h0 := *r; h0.1 := t; h <- wb h0
    ///  r = deref_mut(&mut s)            M.unwinding [drop h] (drop (*r).1)
    ///  drop((*r).1) -> unwind: bbU
    ///  bbU: (*r).1 = move t; drop(s)
    /// ```
    fn local_refills(
        &mut self,
        body: &mut Body<'tcx>,
        x: usize,
        i: usize,
        chain: &[usize],
        leaves: &mut [Leaf<'tcx>],
        span: rustc_span::Span,
    ) -> Res<usize> {
        let tcx = self.cx.tcx;
        let caps = body
            .lent
            .as_ref()
            .map(|l| l.caps.clone())
            .unwrap_or_default();
        let mut holders: Vec<(Local, Local)> = Vec::new();
        let mut code = Vec::new();
        for (dst, src) in self.chain_refills(chain) {
            // chain_leaves refused a drop with code over a refill it cannot name.
            if dst == "?" {
                continue;
            }
            let (to, steps) = self.refill_target(body, &dst, span)?;
            // A local that the table refills as a whole is the value moved in (chain_leaves).
            if caps.contains(&to.local) || (steps.is_empty() && to.projection.is_empty()) {
                continue;
            }
            let holds = |l: &Leaf<'tcx>| {
                l.place.local == to.local
                    && l.place.projection.len() <= to.projection.len()
                    && to.projection[..l.place.projection.len()] == l.place.projection[..]
            };
            if !leaves.iter().any(holds) {
                continue;
            }
            if to.projection.iter().any(|e| matches!(e, PlaceElem::Deref)) {
                return self.err(span, format!("a cleanup block of this unwind edge refills _{dst} behind a reference, and a later drop of the chain drops the value that holds it"));
            }
            if src == "?" {
                // chain_leaves refused a drop with code over a refill it cannot name in place.
                if steps.is_empty() && to == self.place(body, &dst, None, span)? {
                    continue;
                }
                return self.err(span, format!("a cleanup block of this unwind edge moves into _{dst} a value that the table of rustc's drops does not name, and a later drop of the chain drops the value that holds it"));
            }
            let from = self.place(body, &src, None, span)?;
            let (value, wbs) = self.refill_value(body, &steps, Operand::Copy(from), span);
            code.extend(wbs);
            let h = match holders.iter().find(|(l, _)| *l == to.local) {
                Some((_, h)) => *h,
                None => {
                    let h = body.fresh(body.locals[to.local.as_usize()].ty);
                    body.locals[h.as_usize()].lean_ty =
                        body.locals[to.local.as_usize()].lean_ty.clone();
                    if !to.projection.is_empty() {
                        code.push(Stmt {
                            kind: StmtKind::Assign(
                                Place::from(h),
                                Rv::Use(Operand::Copy(Place::from(to.local))),
                            ),
                            span,
                        });
                    }
                    holders.push((to.local, h));
                    h
                }
            };
            code.push(Stmt {
                kind: StmtKind::Assign(
                    Place::from(h).project_deeper(&to.projection, tcx),
                    Rv::Use(value),
                ),
                span,
            });
            for l in leaves.iter_mut().filter(|l| holds(&**l)) {
                l.place = Place::from(h).project_deeper(&l.place.projection, tcx);
            }
        }
        let n = code.len();
        if n > 0 {
            let tail = body.blocks[x].stmts.split_off(i);
            body.blocks[x].stmts.extend(code);
            body.blocks[x].stmts.extend(tail);
        }
        Ok(n)
    }

    /// True when a region of UninitSlice::new that borrows a value of the lent of this body is
    /// live in front of statement i of block x: the bytes written into it are in the region,
    /// and the value a lent entry would get there is stale (views.rs). An await of the body
    /// reads them back where the future is dropped (emit_body.rs lent_apply), an unwind edge
    /// does not.
    fn region_live(&self, body: &Body<'tcx>, x: usize, i: usize) -> bool {
        let caps = body
            .lent
            .as_ref()
            .map(|l| l.caps.clone())
            .unwrap_or_default();
        body.views
            .iter()
            .filter(|v| caps.contains(&v.cap))
            .any(|v| {
                let live = crate::views::liveness(self.cx, body, &v.holders);
                live.get(x)
                    .and_then(|b| b.get(i))
                    .is_some_and(|s| !s.is_empty())
            })
    }

    /// Puts the marker of leaves in front of statement i of block x (ir.rs StmtKind::Unwind),
    /// with the holders of the captures that the cleanup chain refills when this body runs lent
    /// (refill_holders). A guarded leaf gets its guard local now, and its guard code in front of
    /// the marker at the end (unwind_guards). COMMONWARE_UNWIND_REPORT names a file that gets
    /// one line per marker: the crate, the body, the location, the statement and the types of
    /// the leaves.
    fn mark(
        &mut self,
        body: &mut Body<'tcx>,
        x: usize,
        i: usize,
        leaves: Vec<Leaf<'tcx>>,
        chain: &[usize],
        span: rustc_span::Span,
    ) -> Res<()> {
        if let Some(path) = &self.report {
            use std::io::Write;
            let tcx = self.cx.tcx;
            let tys: Vec<String> = leaves
                .iter()
                .map(|l| format!("{}", body.place_ty(tcx, l.place).ty))
                .collect();
            let at = tcx.sess.source_map().span_to_diagnostic_string(span);
            let kind = match body.blocks[x].stmts.get(i).map(|s| &s.kind) {
                Some(StmtKind::Call { .. }) => "call",
                Some(StmtKind::Await { .. }) => "await",
                Some(StmtKind::Assert { .. }) | Some(StmtKind::Assign(_, Rv::Checked(..))) => {
                    "assert"
                }
                Some(StmtKind::Assign(_, Rv::DropGlue(_) | Rv::DropGlueIf(..))) => "drop",
                Some(_) => "op",
                None => "panic",
            };
            let name = self
                .cx
                .lean_name(body.def_id)
                .unwrap_or_else(|_| tcx.def_path_str(body.def_id));
            let line = format!(
                "{}\t{name}\t{at}\t{kind}\t{}\n",
                tcx.crate_name(rustc_span::def_id::LOCAL_CRATE),
                tys.join(" ; ")
            );
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| format!("open {path}: {e}"))?;
            file.write_all(line.as_bytes())
                .map_err(|e| format!("write {path}: {e}"))?;
        }
        if self.runs_lent(body) && self.region_live(body, x, i) {
            return self.err(span, "this body runs the drops it was lent where this statement panics, on the values it borrows, and a region of UninitSlice::new borrows one of them here: the entries would miss the bytes written there");
        }
        let mut leaves = leaves;
        let i = i + self.local_refills(body, x, i, chain, &mut leaves, span)?;
        let (entries, guarded) = self.entries(body, leaves, span)?;
        let before = body.blocks[x].stmts.len();
        let holders = if self.runs_lent(body) {
            self.refill_holders(body, x, i, chain, span)?
        } else {
            Vec::new()
        };
        let at = i + body.blocks[x].stmts.len() - before;
        body.blocks[x].stmts.insert(
            at,
            Stmt {
                kind: StmtKind::Unwind(entries, holders),
                span,
            },
        );
        if !guarded.is_empty() {
            self.pending.push(guarded);
        }
        Ok(())
    }

    /// The guards of every unwind marker, each computed in front of its marker, and of every
    /// call that hands its drops to its callee, in front of the call (sync_lent_site). The last
    /// place first: guard code splits the block in front of it.
    fn unwind_guards(&mut self, body: &mut Body<'tcx>) -> Res<()> {
        let mut groups: Vec<((usize, usize), Vec<(Local, Leaf<'tcx>)>)> = Vec::new();
        for group in std::mem::take(&mut self.pending) {
            let g = group[0].0;
            let holds = |s: &Stmt<'tcx>| matches!(&s.kind, StmtKind::Unwind(es, _) if es.iter().any(|(f, p)| *f == Some(g) || (p.projection.is_empty() && p.local == g)));
            let at = body
                .blocks
                .iter()
                .enumerate()
                .find_map(|(x, blk)| blk.stmts.iter().position(holds).map(|i| (x, i)));
            let Some(at) = at else {
                return self.err(body.span, "an unwind marker lost its place");
            };
            groups.push((at, group));
        }
        for (made, group) in std::mem::take(&mut self.site_guards) {
            let call = |s: &Stmt<'tcx>| matches!(&s.kind, StmtKind::Call { dest, .. } if dest.as_local() == Some(made));
            let at = body
                .blocks
                .iter()
                .enumerate()
                .find_map(|(x, blk)| blk.stmts.iter().position(call).map(|i| (x, i)));
            let Some(at) = at else {
                return self.err(
                    body.span,
                    "a call that hands its drops to its callee lost its place",
                );
            };
            groups.push((before_marker(body, at), group));
        }
        groups.sort_by(|p, q| q.0.cmp(&p.0));
        for ((x, i), group) in groups {
            let span = body.blocks[x].stmts[i].span;
            self.guards(body, x, i, &group, span)?;
        }
        Ok(())
    }
}

/// The steps of an elaborated drop with each place within d named within s instead.
fn rekey(steps: &[Step], d: &str, s: &str) -> Vec<Step> {
    let key = |k: &String| {
        if crate::drops2::within(k, d) {
            format!("{s}{}", &k[d.len()..])
        } else {
            k.clone()
        }
    };
    steps
        .iter()
        .map(|st| match st {
            Step::Drop(k) => Step::Drop(key(k)),
            Step::Free => Step::Free,
            Step::Set(f, v) => Step::Set(*f, *v),
            Step::Flag(f, a, b) => Step::Flag(*f, rekey(a, d, s), rekey(b, d, s)),
            Step::Variant(k, arms) => Step::Variant(
                key(k),
                arms.iter()
                    .map(|(vs, a)| (vs.clone(), rekey(a, d, s)))
                    .collect(),
            ),
        })
        .collect()
}
