//! Checks the entries of targets.toml against the compiled crates, and sorts every entry by
//! what a reviewer must still believe for it (the census on TRUSTED-RULES.md).
//!
//! ```text
//!  session of one crate (extract.rs)            page (trust.rs, extract.sh)
//!  any_glob --seen--> entry: items it matched   reads the stats file:
//!  end of run:                                   hit lines    an entry of a list that
//!   quiet_events: the event code a listed  -->                 matched nothing is an error
//!    body skips is effect free by MIR            quiet lines  the census: each entry
//!   quiet_drop, no_drop, drop_models: the       drop lines   as WIRING, CHECKED,
//!    destructors the drop glue reaches                         CHECKABLE or HUMAN
//!   effects of every function of the crate      fx lines
//!    (fx lines, read by later crates)
//! ```
//!
//! The stats file (COMMONWARE_EXTRACT_STATS) carries the lines between the sessions. Cargo
//! compiles a crate after the crates it depends on, so a session finds the effects of the
//! functions of every target crate below it there.
//!
//! An entry may end in fields after its reason, each as " | name: value". The field panics
//! lists the places at which the code that a quiet_events entry skips can panic, each as
//! "file: code": the file, and text of the source line of the panic that no other line of the
//! file holds (no comma, no double quote). A field never names a source line: an edit that moves the code would make the
//! extraction fail. The field destructors lists the destructors that the drop glue of the types a
//! quiet_drop, no_drop or drop_models entry names reaches besides the release of memory
//! (glue_leaves). Each check fails when the set it finds differs.

use crate::{
    config::{CrateConfig, any_glob, glob},
    cx::Cx,
    ir::Res,
};
use rustc_hir::{def::DefKind, def_id::DefId};
use rustc_middle::{
    mir::{self, Body, StatementKind, TerminatorKind},
    ty::{self, GenericArgs, Ty},
};
use rustc_span::Span;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt::Write as _,
};

/// What a reviewer must believe for an entry, from least to most.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Class {
    /// Selects or wires code, or makes the model more general. No claim about Rust.
    Wiring,
    /// A claim that a check of the build confirms. The build fails when it is false.
    Checked,
    /// A claim that a check on MIR, types or the crate graph could confirm. None runs yet.
    Checkable,
    /// A claim about behaviour that the compiler does not show. A person reads the reason.
    Human,
}

impl Class {
    fn name(self) -> &'static str {
        match self {
            Class::Wiring => "WIRING",
            Class::Checked => "CHECKED",
            Class::Checkable => "CHECKABLE",
            Class::Human => "HUMAN",
        }
    }
}

/// The kinds of HUMAN claim, each with the sentence a reviewer must believe for every entry
/// of the kind. The reason of the entry says why it holds there.
const KINDS: &[(&str, &str)] = &[
    (
        "observability",
        "Observability code (events, spans, logs, metrics) changes no state the model has and does not panic, nor does the code it is handed.",
    ),
    (
        "hand model",
        "A Lean model written by hand means what the Rust item does, for every caller.",
    ),
    (
        "destructor",
        "The destructor of the type releases memory and runs no code the model could observe.",
    ),
    (
        "cell",
        "A copy of the Lean value of a type that holds state behind a shared reference is still right.",
    ),
    (
        "invariant",
        "An invariant of the Rust code that no check follows holds where the entry says.",
    ),
    (
        "event panic",
        "The operations of skipped event code at the lines the entry lists cannot panic.",
    ),
    (
        "admitted defect",
        "The translation is known to differ from Rust here. A result that depends on it is not shown.",
    ),
];

/// Each list of targets.toml: its class, the kind of its claim when it is HUMAN, and what
/// checks it or would check it. classify refines the class of single entries.
const KEYS: &[(&str, Class, &str, &str)] = &[
    (
        "roots",
        Class::Wiring,
        "",
        "selects what to extract. A pattern that matches nothing is an error (extract.rs)",
    ),
    (
        "imports",
        Class::Wiring,
        "",
        "a Lean module the generated files import (lake build)",
    ),
    (
        "type_imports",
        Class::Wiring,
        "",
        "a hand-model module that Types.lean imports (lake build)",
    ),
    ("base", Class::Wiring, "", "a type that goes to Base.lean"),
    (
        "memory",
        Class::Wiring,
        "",
        "a switch that makes the translation of raw memory, Arcs or atomics more exact",
    ),
    (
        "events",
        Class::Wiring,
        "",
        "the model draws whether each event is enabled and runs the effects of its arguments when it is: it covers both runs",
    ),
    (
        "weak",
        Class::Wiring,
        "",
        "the atomics of the function are weak operations, the more general model. An access in a function that no entry lists is refused (weak.rs)",
    ),
    (
        "counted_arcs",
        Class::Wiring,
        "",
        "the Arc counts its references, the more exact model",
    ),
    (
        "unknown_drops",
        Class::Wiring,
        "",
        "the destructor stays uninterpreted, so no proof can use it",
    ),
    (
        "dyn_futures",
        Class::Wiring,
        "",
        "an async block that the function unsizes to dyn Future is a stored future: data of its code, captures and answers (Core/DynFut.lean), run through the generated table of its output type",
    ),
    (
        "unwind_edges",
        Class::Wiring,
        "",
        "a panic in the function runs the drops of the unwind edge of the call, assert or drop that panicked, as rustc's cleanup blocks say (Core/Unwind.lean). Every other body ends at the panic without them",
    ),
    (
        "sync_lent",
        Class::Wiring,
        "",
        "the function takes the drops of a caller whose unwind edge drops a value it borrows by &mut, and runs them at each of its unwind edges on the value as it left it (drops_gen.rs takes_sync_lent). A call of a function that no entry names is refused at such an edge, and a body that takes them is refused where it cannot run them exactly",
    ),
    (
        "quiet_events",
        Class::Checked,
        "event panic",
        "config_check.rs: every call of the skipped event code is free of effects by its MIR, to a fixed point, and it panics only at the code the entry lists",
    ),
    (
        "opaque",
        Class::Human,
        "hand model",
        "the differential suite tests some models",
    ),
    ("unsafe_models", Class::Human, "hand model", ""),
    (
        "tickets",
        Class::Human,
        "hand model",
        "peephole.rs checks that ticket blocks only read tickets",
    ),
    (
        "drop_models",
        Class::Human,
        "hand model",
        "drops.rs checks that the Destruct instance is the model",
    ),
    (
        "erase",
        Class::Human,
        "observability",
        "gate.rs checks the arguments of erased calls",
    ),
    ("erase_params", Class::Human, "observability", ""),
    ("erased_objects", Class::Human, "observability", ""),
    ("quiet_drop", Class::Human, "destructor", ""),
    (
        "no_drop",
        Class::Human,
        "destructor",
        "drops.rs checks what the type holds through its type arguments",
    ),
    ("cells", Class::Human, "cell", ""),
    ("holders", Class::Human, "cell", ""),
    ("value_cells", Class::Human, "cell", ""),
    (
        "shared_reads",
        Class::Checkable,
        "invariant",
        "the MIR of the callee could show that it only reads",
    ),
    (
        "forwards",
        Class::Checkable,
        "hand model",
        "the MIR of the impl for &mut T could show that each method calls the same method on T (needs the dependency built with its MIR)",
    ),
    (
        "shared_heads",
        Class::Checkable,
        "hand model",
        "the MIR of the two impls in std could show that one calls the other",
    ),
    ("uncounted_arc_drops", Class::Human, "invariant", ""),
    ("seqcst_sites", Class::Human, "invariant", ""),
    ("atomic_cells", Class::Human, "invariant", ""),
];

/// Lists whose entries are globs that some rule matches against the items the extraction
/// meets. Each entry must match one (page). roots are checked by extract.rs.
const GLOB_KEYS: &[&str] = &["base", "events", "dyn_futures", "unwind_edges", "sync_lent"];

thread_local! {
    /// Per pattern of the session's crate table: how many lookups it matched, and the first
    /// items it matched.
    static HITS: RefCell<BTreeMap<String, (usize, Vec<String>)>> = const { RefCell::new(BTreeMap::new()) };
}

/// Notes that pattern matched text, when hit says so, and returns hit. config::any_glob
/// calls it for every lookup.
pub fn seen(pattern: &str, text: &str, hit: bool) -> bool {
    if hit {
        HITS.with(|h| {
            let mut h = h.borrow_mut();
            match h.get_mut(pattern) {
                Some((n, items)) => {
                    *n += 1;
                    if items.len() < 3 && !items.iter().any(|i| i == text) {
                        items.push(text.to_string());
                    }
                }
                None => {
                    h.insert(pattern.to_string(), (1, vec![text.to_string()]));
                }
            }
        });
    }
    hit
}

/// The reason of an entry without its fields, and the value of the field name.
fn field<'r>(reason: &'r str, name: &str) -> (&'r str, Option<&'r str>) {
    let mut parts = reason.split(" | ");
    let prose = parts.next().unwrap_or("").trim();
    let value = parts
        .filter_map(|p| {
            p.trim()
                .strip_prefix(name)
                .and_then(|r| r.strip_prefix(':'))
        })
        .map(str::trim)
        .next();
    (prose, value)
}

/// The source file and line of a location that Cx::loc prints (file:line:col: line:col).
fn file_line(loc: &str) -> String {
    let mut parts = loc.splitn(3, ':');
    match (parts.next(), parts.next()) {
        (Some(f), Some(l)) => format!("{f}:{l}"),
        _ => loc.to_string(),
    }
}

/// The text with every run of whitespace replaced by one space.
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A place the field panics of a quiet_events entry lists: the file and the source text of the
/// expression that panics, written "file: code". A line number in place of the code is refused.
fn declared_panic(declared: &str) -> Result<(String, String), String> {
    let Some((file, code)) = declared.split_once(':') else {
        return Err(format!(
            "targets.toml: the panic {declared} names no code: write it as file: code, the file and the source text of the expression that panics"
        ));
    };
    let code = squash(code);
    if code.is_empty() || code.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!(
            "targets.toml: the panic {declared} names a source line: an edit that moves the line would make the extraction fail. Write it as file: code, the file and the source text of the expression that panics"
        ));
    }
    Ok((file.trim().to_string(), code))
}

/// The text of the source line that found (file:line, a path relative to the working
/// directory) names, its whitespace squashed. None when the file cannot be read there.
fn line_text(cx: &Cx<'_, '_>, found: &str) -> Option<String> {
    let (path, line) = found.rsplit_once(':')?;
    let n: usize = line.parse().ok()?;
    let dir = cx.tcx.sess.opts.working_dir.local_path()?;
    let text = std::fs::read_to_string(dir.join(path)).ok()?;
    text.lines().nth(n.checked_sub(1)?).map(squash)
}

/// True when the declared place (a path suffix and code) names found (file:line): the path ends
/// with the declared file and the line holds the code.
fn names_panic(cx: &Cx<'_, '_>, declared: &(String, String), found: &str) -> bool {
    let (file, code) = declared;
    let Some((path, _)) = found.rsplit_once(':') else {
        return false;
    };
    (path == file || path.ends_with(&format!("/{file}")))
        && line_text(cx, found).is_some_and(|t| t.contains(code.as_str()))
}

/// Refuses an entry of targets.toml whose fields name a source line (a token "file.rs:N"): an
/// edit that moves the line would make the extraction fail. The prose of a reason may cite
/// lines, which no check reads.
fn line_pins(cfg: &CrateConfig) -> Res<()> {
    for (key, pattern, reason) in &cfg.trusted {
        for part in reason.split(" | ").skip(1) {
            let Some((name, value)) = part.split_once(':') else {
                continue;
            };
            let pinned = value.match_indices(".rs:").any(|(i, _)| {
                value[i + 4..]
                    .trim_start()
                    .starts_with(|c: char| c.is_ascii_digit())
            });
            if pinned {
                return Err(format!(
                    "targets.toml: the {key} entry {pattern} names a source line in its field {}: {}. An edit that moves the line would make the extraction fail: name the code instead",
                    name.trim(),
                    value.trim()
                ));
            }
        }
    }
    Ok(())
}

/// What running a function can do besides computing its result.
#[derive(Clone, Default, Debug)]
struct Fx {
    /// The first effect found, with its location: a write through a pointer, an atomic, a
    /// lock, I/O, a loop, a call whose body cannot be read. None when there is none.
    effect: Option<String>,
    /// The lines at which it can panic.
    panics: BTreeSet<String>,
}

impl Fx {
    fn effect(what: String) -> Fx {
        Fx {
            effect: Some(what),
            panics: BTreeSet::new(),
        }
    }

    fn add(&mut self, other: &Fx, context: impl FnOnce() -> String) {
        if self.effect.is_none() {
            if let Some(e) = &other.effect {
                self.effect = Some(format!("{}, which {e}", context()));
            }
        }
        self.panics.extend(other.panics.iter().cloned());
    }

    fn merge(&mut self, other: Fx) {
        if self.effect.is_none() {
            self.effect = other.effect;
        }
        self.panics.extend(other.panics);
    }
}

/// Intrinsics that compute a value from their arguments, read nothing behind a pointer and
/// have no precondition whose failure is undefined behaviour.
const PURE_INTRINSICS: &[&str] = &[
    "size_of",
    "align_of",
    "min_align_of",
    "size_of_val",
    "align_of_val",
    "needs_drop",
    "type_id",
    "type_name",
    "likely",
    "unlikely",
    "cold_path",
    "ub_checks",
    "contract_checks",
    "ctpop",
    "ctlz",
    "cttz",
    "bswap",
    "bitreverse",
    "rotate_left",
    "rotate_right",
    "add_with_overflow",
    "sub_with_overflow",
    "mul_with_overflow",
    "wrapping_add",
    "wrapping_sub",
    "wrapping_mul",
    "saturating_add",
    "saturating_sub",
    "three_way_compare",
    "discriminant_value",
    "black_box",
    "ptr_metadata",
    "aggregate_raw_ptr",
    "arith_offset",
    "ptr_guaranteed_cmp",
];

/// Intrinsics whose call is undefined behaviour when a precondition fails (an assumption that
/// is false, an overflow, a division that is not exact, an offset out of bounds, a value
/// invalid for its type, overlapping bits, a zero count). The check cannot see the
/// precondition, so a call is an effect.
const UB_INTRINSICS: &[&str] = &[
    "assume",
    "transmute",
    "transmute_unchecked",
    "unchecked_add",
    "unchecked_sub",
    "unchecked_mul",
    "unchecked_div",
    "unchecked_rem",
    "unchecked_shl",
    "unchecked_shr",
    "exact_div",
    "offset",
    "disjoint_bitor",
    "ctlz_nonzero",
    "cttz_nonzero",
];

/// The functions of alloc that release memory. Releasing memory is no effect of the model.
const DEALLOC: &[&str] = &[
    "alloc::alloc::dealloc",
    "alloc::alloc::__rust_dealloc",
    "alloc::alloc::box_free",
    "alloc::alloc::Global::Allocator::deallocate",
];

/// The effects of the functions that a session meets, by function and type arguments.
struct Effects<'tcx> {
    memo: HashMap<(DefId, GenericArgs<'tcx>), Fx>,
    busy: HashSet<(DefId, GenericArgs<'tcx>)>,
    /// The effects of the functions of the target crates compiled before this one.
    facts: HashMap<String, Fx>,
}

impl<'tcx> Effects<'tcx> {
    fn new(stats: &str) -> Self {
        let mut facts: HashMap<String, Fx> = HashMap::new();
        for line in stats.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() == 6 && f[1] == "cfg" && f[2] == "fx" {
                let fx = facts.entry(f[3].to_string()).or_default();
                if f[4] != "-" && fx.effect.is_none() {
                    fx.effect = Some(f[4].to_string());
                }
                fx.panics.extend(
                    f[5].split(';')
                        .filter(|p| !p.is_empty())
                        .map(str::to_string),
                );
            }
        }
        Effects {
            memo: HashMap::new(),
            busy: HashSet::new(),
            facts,
        }
    }

    /// The effects of a call of def with args, in the typing environment tenv of the body
    /// being checked, whose type parameters args may name.
    fn call(
        &mut self,
        cx: &Cx<'_, 'tcx>,
        tenv: ty::TypingEnv<'tcx>,
        def: DefId,
        args: GenericArgs<'tcx>,
    ) -> Res<Fx> {
        let tcx = cx.tcx;
        if matches!(tcx.def_kind(def), DefKind::Ctor(..)) {
            return Ok(Fx::default());
        }
        if let Some(i) = tcx.intrinsic(def) {
            return Ok(intrinsic(i.name.as_str()));
        }
        let args = tcx.erase_and_anonymize_regions(args);
        let inst = match ty::Instance::try_resolve(tcx, tenv, def, args) {
            Ok(Some(inst)) => inst,
            _ => {
                return Ok(Fx::effect(
                    "cannot be resolved: its bounds leave the impl open".into(),
                ));
            }
        };
        match inst.def {
            ty::InstanceKind::Item(d) => self.body(cx, tenv, d, inst.args),
            ty::InstanceKind::Intrinsic(d) => Ok(intrinsic(tcx.item_name(d).as_str())),
            ty::InstanceKind::Shim(ty::ShimKind::DropGlue(_, None)) => Ok(Fx::default()),
            ty::InstanceKind::Shim(ty::ShimKind::DropGlue(_, Some(t))) => drop_fx(cx, tenv, t),
            ty::InstanceKind::Shim(ty::ShimKind::ClosureOnce { .. }) => {
                match inst.args.type_at(0).kind() {
                    ty::Closure(c, cargs) => self.body(cx, tenv, *c, *cargs),
                    _ => Ok(Fx::effect(format!("is the shim {inst}"))),
                }
            }
            ty::InstanceKind::Virtual(..) => Ok(Fx::effect("is a method of a trait object".into())),
            _ => Ok(Fx::effect(format!("is the shim {inst}"))),
        }
    }

    /// The effects of the body of def with args.
    fn body(
        &mut self,
        cx: &Cx<'_, 'tcx>,
        tenv: ty::TypingEnv<'tcx>,
        def: DefId,
        args: GenericArgs<'tcx>,
    ) -> Res<Fx> {
        let tcx = cx.tcx;
        let key = (def, args);
        if let Some(fx) = self.memo.get(&key) {
            return Ok(fx.clone());
        }
        let path = crate::names::path(tcx, def)
            .map(|p| crate::names::rust_path(&p))
            .unwrap_or_else(|_| tcx.def_path_str(def));
        if DEALLOC.contains(&path.as_str()) {
            return Ok(Fx::default());
        }
        if !def.is_local() {
            if let Some(fx) = self.facts.get(&path) {
                return Ok(fx.clone());
            }
        }
        if !self.busy.insert(key) {
            return Ok(Fx::effect("calls itself, so it may not end".into()));
        }
        let fx = match read_body(cx, def) {
            Some(body) => self.walk(cx, tenv, &body, args),
            None => Ok(Fx::effect(format!(
                "has no body the driver can read: {path} is an item of another crate whose metadata holds no MIR for it"
            ))),
        };
        self.busy.remove(&key);
        let fx = fx?;
        self.memo.insert(key, fx.clone());
        Ok(fx)
    }

    /// The effects of a body whose types take args. Cleanup blocks run only after a panic,
    /// which counts by itself.
    fn walk(
        &mut self,
        cx: &Cx<'_, 'tcx>,
        tenv: ty::TypingEnv<'tcx>,
        body: &Body<'tcx>,
        args: GenericArgs<'tcx>,
    ) -> Res<Fx> {
        let mut fx = Fx::default();
        let at = |span: Span| cx.loc(span);
        if rustc_data_structures::graph::is_cyclic(&body.basic_blocks) {
            fx.effect = Some(format!("loops at {}, so it may not end", at(body.span)));
        }
        for data in body.basic_blocks.iter() {
            if data.is_cleanup {
                continue;
            }
            for st in &data.statements {
                if let Some(what) = stmt_effect(st) {
                    fx.merge(Fx::effect(format!("{what} at {}", at(st.source_info.span))));
                }
            }
            let term = data.terminator();
            let one = self.term(
                cx,
                tenv,
                body,
                args,
                &term.kind,
                term.source_info.span,
                false,
            )?;
            fx.merge(one);
        }
        Ok(fx)
    }

    /// The effects of one terminator. In event code (event), the calls that the erase pass
    /// trusts are skipped.
    #[allow(clippy::too_many_arguments)]
    fn term(
        &mut self,
        cx: &Cx<'_, 'tcx>,
        tenv: ty::TypingEnv<'tcx>,
        body: &Body<'tcx>,
        args: GenericArgs<'tcx>,
        kind: &TerminatorKind<'tcx>,
        span: Span,
        event: bool,
    ) -> Res<Fx> {
        let tcx = cx.tcx;
        let inst = |t: Ty<'tcx>| -> Ty<'tcx> {
            let t = ty::EarlyBinder::bind(tcx, t)
                .instantiate(tcx, args)
                .skip_normalization();
            tcx.try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(t))
                .unwrap_or(t)
        };
        Ok(match kind {
            TerminatorKind::Assert { .. } => Fx {
                effect: None,
                panics: [file_line(&cx.loc(span))].into(),
            },
            TerminatorKind::Call {
                func,
                args: call_args,
                ..
            }
            | TerminatorKind::TailCall {
                func,
                args: call_args,
                ..
            } => {
                let fty = inst(func.ty(body, tcx));
                let ty::FnDef(def, gargs) = fty.kind() else {
                    return Ok(Fx::effect(format!(
                        "calls a function value of type {fty} at {}",
                        cx.loc(span)
                    )));
                };
                let Some(gargs) = gargs.no_bound_vars() else {
                    return Ok(Fx::effect(format!(
                        "calls {} with bound type arguments at {}",
                        tcx.def_path_str(*def),
                        cx.loc(span)
                    )));
                };
                let def = *def;
                let output = tcx.fn_sig(def).skip_binder().skip_binder().output();
                if output.is_never() {
                    return Ok(Fx {
                        effect: None,
                        panics: [file_line(&cx.loc(span))].into(),
                    });
                }
                // A question the extractor cannot answer about the callee counts as an effect.
                if trusted_call(cx, def, gargs).unwrap_or(false) {
                    // The erase pass checks the arguments of an erased call in event code. Here
                    // each one must be inert unless an erase_params entry names the callee.
                    if !event && !trusted_format(cx, def) {
                        let callee = crate::names::path(tcx, def)
                            .map(|p| crate::names::rust_path(&p))
                            .unwrap_or_default();
                        if !any_glob(&cx.cfg.erase_params, &callee) {
                            for a in call_args.iter() {
                                let t = inst(a.node.ty(body, tcx));
                                if let Some(why) =
                                    crate::gate::not_inert(cx, tenv, t).unwrap_or_else(Some)
                                {
                                    return Ok(Fx::effect(format!(
                                        "hands erased code {} a value that is not inert: {why}",
                                        tcx.def_path_str(def)
                                    )));
                                }
                            }
                        }
                    }
                    return Ok(Fx::default());
                }
                let mut fx = Fx::default();
                let mut one = self.call(cx, tenv, def, gargs).unwrap_or_else(Fx::effect);
                // A panic inside core, alloc or std is placed at the call that reaches it, the
                // method name and arguments of a call written as a method.
                if crate::drops::is_std_item(tcx, def) && !one.panics.is_empty() {
                    let at = match kind {
                        TerminatorKind::Call { fn_span, .. } => *fn_span,
                        _ => span,
                    };
                    one.panics = [file_line(&cx.loc(at))].into();
                }
                fx.add(&one, || {
                    format!("calls {} at {}", tcx.def_path_str(def), cx.loc(span))
                });
                fx
            }
            TerminatorKind::Drop { place, .. } => {
                let mut fx = Fx::default();
                let one =
                    drop_fx(cx, tenv, inst(place.ty(body, tcx).ty)).unwrap_or_else(Fx::effect);
                fx.add(&one, || format!("drops a value at {}", cx.loc(span)));
                fx
            }
            TerminatorKind::InlineAsm { .. } => {
                Fx::effect(format!("runs inline assembly at {}", cx.loc(span)))
            }
            TerminatorKind::Yield { .. } | TerminatorKind::CoroutineDrop => {
                Fx::effect(format!("suspends a coroutine at {}", cx.loc(span)))
            }
            _ => Fx::default(),
        })
    }
}

/// The effect of an intrinsic by its name.
fn intrinsic(name: &str) -> Fx {
    if PURE_INTRINSICS.contains(&name) {
        Fx::default()
    } else if UB_INTRINSICS.contains(&name) {
        Fx::effect(format!(
            "is the intrinsic {name}, which is undefined behaviour when its precondition fails"
        ))
    } else {
        Fx::effect(format!(
            "is the intrinsic {name}, which is not free of effects"
        ))
    }
}

/// The effect of a statement: a write through a pointer.
fn stmt_effect(st: &mir::Statement<'_>) -> Option<&'static str> {
    let deref = |p: &mir::Place<'_>| {
        p.projection
            .iter()
            .any(|e| matches!(e, mir::ProjectionElem::Deref))
    };
    match &st.kind {
        StatementKind::Assign(b) if deref(&b.0) => Some("writes through a pointer"),
        StatementKind::SetDiscriminant { place, .. } if deref(place) => {
            Some("writes through a pointer")
        }
        StatementKind::Intrinsic(i)
            if matches!(**i, mir::NonDivergingIntrinsic::CopyNonOverlapping(..)) =>
        {
            Some("copies memory through a pointer")
        }
        _ => None,
    }
}

/// The effect of dropping a value of type t: none when its destructor runs no code
/// (drops.rs drop_code).
fn drop_fx<'tcx>(cx: &Cx<'_, 'tcx>, tenv: ty::TypingEnv<'tcx>, t: Ty<'tcx>) -> Res<Fx> {
    Ok(match crate::drops::drop_code(cx, tenv, t, 0)? {
        crate::drops::DropCode::None => Fx::default(),
        crate::drops::DropCode::Code => {
            Fx::effect(format!("is of type {t}, whose destructor runs code"))
        }
        crate::drops::DropCode::Refused(why) => Fx::effect(why),
    })
}

/// The MIR of def: built MIR of a local body, else the MIR its crate ships.
fn read_body<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId) -> Option<Body<'tcx>> {
    let tcx = cx.tcx;
    if let Some(local) = def.as_local() {
        tcx.hir_maybe_body_owned_by(local)?;
        let steal = tcx.mir_built(local);
        if !steal.is_stolen() {
            return Some(steal.borrow().clone());
        }
        // The MIR of a constant is its value, which rustc evaluates.
        return tcx
            .def_kind(def)
            .is_fn_like()
            .then(|| tcx.optimized_mir(def).clone());
    }
    if tcx.is_mir_available(def) {
        return Some(tcx.optimized_mir(def).clone());
    }
    if tcx.is_const_fn(def) {
        return Some(tcx.mir_for_ctfe(def).clone());
    }
    None
}

/// True for a call that the erase pass trusts: an item an erase entry names, a method of
/// any trait on an erased value, a builder of format arguments, a call of core, alloc or std
/// whose type arguments are all erased.
fn trusted_call<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId, gargs: GenericArgs<'tcx>) -> Res<bool> {
    let tcx = cx.tcx;
    let first_erased = gargs
        .types()
        .next()
        .map(|t| cx.is_erased_ty(t))
        .transpose()?
        .unwrap_or(false);
    if (tcx.trait_of_assoc(def).is_some() && first_erased)
        || cx.class(def)? == crate::cx::Class::Erased
    {
        return Ok(true);
    }
    if trusted_format(cx, def) {
        return Ok(true);
    }
    let std_on_erased = crate::drops::is_std_item(tcx, def)
        && gargs.types().next().is_some()
        && gargs
            .types()
            .map(|t| cx.is_erased_ty(t))
            .collect::<Res<Vec<bool>>>()?
            .into_iter()
            .all(|e| e);
    Ok(std_on_erased)
}

/// True for an item of core::fmt::rt or a constructor of fmt::Arguments: they store
/// references and call nothing.
fn trusted_format(cx: &Cx<'_, '_>, def: DefId) -> bool {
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

/// The call site of the outermost erased macro that produced span (erase.rs).
fn erased_site(cx: &Cx<'_, '_>, span: Span) -> Option<Span> {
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
        if any_glob(&cx.cfg.erase, &path) {
            site = Some(expn.call_site);
        }
    }
    site
}

/// Checks every body that a quiet_events entry names. The code of its erased macros, which
/// the model skips when the event is enabled, may call only functions whose MIR is free of
/// effects, and may panic only at the lines the field panics of the entry lists. Returns the
/// panic lines found per entry, by its index among the quiet_events entries.
fn quiet_events<'tcx>(
    cx: &Cx<'_, 'tcx>,
    fx: &mut Effects<'tcx>,
) -> Res<BTreeMap<usize, BTreeSet<String>>> {
    let tcx = cx.tcx;
    let entries: Vec<(&String, &String)> = cx
        .cfg
        .trusted
        .iter()
        .filter(|(k, _, _)| k == "quiet_events")
        .map(|(_, p, r)| (p, r))
        .collect();
    let mut found: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    // The line of the event code through which each panic line is reached.
    let mut via: BTreeMap<String, String> = BTreeMap::new();
    if entries.is_empty() {
        return Ok(found);
    }
    // Closures and coroutines are body owners, not items: the body of an async fn is one.
    for local in tcx.hir_body_owners() {
        let def = local.to_def_id();
        if !tcx.def_kind(def).is_fn_like() {
            continue;
        }
        let Ok(parts) = crate::names::path(tcx, def) else {
            continue;
        };
        let path = crate::names::rust_path(&parts);
        let listed: Vec<usize> = entries
            .iter()
            .enumerate()
            .filter(|(_, (p, _))| glob(p, &path))
            .map(|(i, _)| i)
            .collect();
        if listed.is_empty() {
            continue;
        }
        let Some(body) = read_body(cx, def) else {
            return cx.err(
                tcx.def_span(def),
                format!(
                    "{path} is listed under quiet_events, and its MIR is not available to check"
                ),
            );
        };
        let tenv = ty::TypingEnv::post_analysis(tcx, tcx.typeck_root_def_id(def));
        let args = ty::GenericArgs::identity_for_item(tcx, def);
        // The event code: what an erased macro expanded to, and the argument expressions
        // written inside its call.
        let mut sites: Vec<Span> = Vec::new();
        for data in body.basic_blocks.iter() {
            for sp in data
                .statements
                .iter()
                .map(|s| s.source_info.span)
                .chain([data.terminator().source_info.span])
            {
                if let Some(site) = erased_site(cx, sp) {
                    if !sites.contains(&site) {
                        sites.push(site);
                    }
                }
            }
        }
        let inside =
            |sp: Span| sites.iter().any(|s| s.contains(sp)) || erased_site(cx, sp).is_some();
        let mut panics = BTreeSet::new();
        for data in body.basic_blocks.iter() {
            if data.is_cleanup {
                continue;
            }
            for st in &data.statements {
                if inside(st.source_info.span) {
                    if let Some(what) = stmt_effect(st) {
                        return cx.err(st.source_info.span, format!("{path} is listed under quiet_events, and its event code {what}: skipping it would lose that. List the function under events instead"));
                    }
                }
            }
            let term = data.terminator();
            let span = term.source_info.span;
            if !inside(span) {
                continue;
            }
            let one = fx.term(cx, tenv, &body, args, &term.kind, span, true)?;
            if let Some(e) = one.effect {
                return cx.err(span, format!("{path} is listed under quiet_events, and its event code {e}: skipping it would lose that. List the function under events instead"));
            }
            let here = file_line(&cx.loc(span));
            for p in one.panics {
                via.entry(p.clone()).or_insert_with(|| here.clone());
                panics.insert(p);
            }
        }
        for i in listed {
            found.entry(i).or_default().extend(panics.iter().cloned());
        }
    }
    for (i, (pattern, reason)) in entries.iter().enumerate() {
        let Some(got) = found.get(&i) else { continue };
        let declared: Vec<(String, String)> = field(reason, "panics")
            .1
            .map(|v| {
                v.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(declared_panic)
                    .collect::<Result<_, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        if let Some(g) = got
            .iter()
            .find(|g| !declared.iter().any(|d| names_panic(cx, d, g)))
        {
            let through = via
                .get(g)
                .filter(|v| *v != g)
                .map(|v| format!(", reached from the event code at {v}"))
                .unwrap_or_default();
            return Err(format!(
                "{g}: the event code that the quiet_events entry {pattern} skips can panic here{through}: list it in the field panics of the entry as file: code, with the reason it cannot, or list the function under events"
            ));
        }
        if let Some((file, code)) = declared
            .iter()
            .find(|d| !got.iter().any(|g| names_panic(cx, d, g)))
        {
            return Err(format!(
                "targets.toml: the quiet_events entry {pattern} lists a panic at {file}: {code}, which the event code it skips does not have"
            ));
        }
        // The code names one line of its file: a later panic on another line with the same text
        // is not the one the reason speaks of.
        for d in &declared {
            for g in got.iter().filter(|g| names_panic(cx, d, g)) {
                let (path, _) = g.rsplit_once(':').unwrap_or((g.as_str(), ""));
                let n = code_lines(cx, path, &d.1);
                if n != Some(1) {
                    return Err(format!(
                        "targets.toml: the quiet_events entry {pattern} lists a panic at {}: {}, code that {path} has on {} lines: quote enough of the line to name one",
                        d.0,
                        d.1,
                        n.unwrap_or(0)
                    ));
                }
            }
        }
    }
    Ok(found)
}

/// How many lines of the file at path (relative to the working directory) hold code, their
/// whitespace squashed. None when the file cannot be read there.
fn code_lines(cx: &Cx<'_, '_>, path: &str, code: &str) -> Option<usize> {
    let dir = cx.tcx.sess.opts.working_dir.local_path()?;
    let text = std::fs::read_to_string(dir.join(path)).ok()?;
    Some(text.lines().filter(|l| squash(l).contains(code)).count())
}

/// Every entry of the crate table whose pattern some rule matches against items: the trusted
/// lists and the glob lists that wire code, each with its key.
fn glob_entries(cfg: &CrateConfig) -> Vec<(&str, &str)> {
    let mut out: Vec<(&str, &str)> = cfg
        .trusted
        .iter()
        .map(|(k, p, _)| (k.as_str(), p.as_str()))
        .collect();
    for (key, list) in [
        ("base", &cfg.base),
        ("events", &cfg.events),
        ("dyn_futures", &cfg.dyn_futures),
        ("unwind_edges", &cfg.unwind_edges),
        ("sync_lent", &cfg.sync_lent),
    ] {
        out.extend(list.iter().map(|p| (key, p.as_str())));
    }
    out
}

/// Runs the checks of the crate's entries at the end of its extraction, and appends to the
/// stats file what the page needs: which items each entry matched, the panic lines of each
/// quiet_events entry, and the effects of every function of the crate for the crates that
/// depend on it.
pub fn run<'tcx>(cx: &Cx<'_, 'tcx>, krate: &str) -> Res<()> {
    let tcx = cx.tcx;
    let stats_path = std::env::var_os("COMMONWARE_EXTRACT_STATS");
    let stats = stats_path
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default();
    let mut fx = Effects::new(&stats);
    line_pins(cx.cfg)?;
    let quiet = quiet_events(cx, &mut fx)?;
    let drops = drop_entries(cx, &mut fx, krate)?;
    // A trait that an opaque entry names in full is declared by name, without a lookup
    // (extract.rs).
    for local in tcx.hir_crate_items(()).definitions() {
        let def = local.to_def_id();
        if tcx.def_kind(def) != DefKind::Trait {
            continue;
        }
        let Ok(parts) = crate::names::path(tcx, def) else {
            continue;
        };
        let path = crate::names::rust_path(&parts);
        cx.cfg.opaque.iter().filter(|p| **p == path).for_each(|p| {
            seen(p, &path, true);
        });
    }
    let Some(stats_path) = stats_path else {
        return Ok(());
    };
    let clean = |s: &str| s.replace(['\t', '\n'], " ");
    let mut lines = String::new();
    let hits = HITS.with(|h| h.borrow().clone());
    for (key, pattern) in glob_entries(cx.cfg) {
        let (n, items) = hits.get(pattern).cloned().unwrap_or_default();
        let _ = writeln!(
            lines,
            "{krate}\tcfg\thit\t{key}\t{}\t{n}\t{}",
            clean(pattern),
            clean(&items.join(";"))
        );
    }
    for (pattern, names, callers) in opaque_entries(cx, krate)? {
        let list = |v: Vec<String>| {
            if v.is_empty() {
                "-".to_string()
            } else {
                v.join(", ")
            }
        };
        let _ = writeln!(
            lines,
            "{krate}\tcfg\topaque\t{}\t{}\t{}",
            clean(&pattern),
            clean(&list(names)),
            clean(&list(callers))
        );
    }
    for (key, pattern, leaves) in drops {
        let leaves = if leaves.is_empty() {
            "-".to_string()
        } else {
            leaves.into_iter().collect::<Vec<_>>().join(", ")
        };
        let _ = writeln!(
            lines,
            "{krate}\tcfg\tdrop\t{key}\t{}\t{}",
            clean(&pattern),
            clean(&leaves)
        );
    }
    let quiet_patterns: Vec<&String> = cx.cfg.quiet_events.iter().collect();
    for (i, panics) in &quiet {
        let pattern = quiet_patterns
            .get(*i)
            .map(|p| p.as_str())
            .unwrap_or_default();
        let _ = writeln!(
            lines,
            "{krate}\tcfg\tquiet\t{}\t{}",
            clean(pattern),
            clean(&panics.iter().cloned().collect::<Vec<_>>().join(";"))
        );
    }
    // The effects of the functions of this crate, for the crates compiled after it. An item
    // whose effects the check cannot decide has the error as its effect.
    for local in tcx.hir_crate_items(()).definitions() {
        let def = local.to_def_id();
        if !matches!(tcx.def_kind(def), DefKind::Fn | DefKind::AssocFn)
            || tcx.hir_maybe_body_owned_by(local).is_none()
        {
            continue;
        }
        let Ok(parts) = crate::names::path(tcx, def) else {
            continue;
        };
        let path = crate::names::rust_path(&parts);
        let tenv = ty::TypingEnv::post_analysis(tcx, def);
        let args = ty::GenericArgs::identity_for_item(tcx, def);
        let one = fx.body(cx, tenv, def, args).unwrap_or_else(Fx::effect);
        let effect = one
            .effect
            .as_deref()
            .map(clean)
            .unwrap_or_else(|| "-".to_string());
        let _ = writeln!(
            lines,
            "{krate}\tcfg\tfx\t{}\t{effect}\t{}",
            clean(&path),
            clean(&one.panics.iter().cloned().collect::<Vec<_>>().join(";"))
        );
    }
    use std::io::Write as _;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&stats_path)
        .map_err(|e| format!("open {}: {e}", std::path::Path::new(&stats_path).display()))?;
    f.write_all(lines.as_bytes())
        .map_err(|e| format!("write stats: {e}"))
}

/// The data types of the crate and those its bodies hold in their locals, by path.
fn met_adts<'tcx>(cx: &Cx<'_, 'tcx>) -> BTreeMap<String, DefId> {
    let tcx = cx.tcx;
    let mut out = BTreeMap::new();
    let mut add = |def: DefId| {
        if let Ok(p) = crate::names::path(tcx, def) {
            out.entry(crate::names::rust_path(&p)).or_insert(def);
        }
    };
    for local in tcx.hir_crate_items(()).definitions() {
        if matches!(
            tcx.def_kind(local),
            DefKind::Struct | DefKind::Enum | DefKind::Union
        ) {
            add(local.to_def_id());
        }
    }
    for local in tcx.hir_body_owners() {
        if !tcx.def_kind(local).is_fn_like() {
            continue;
        }
        let Some(body) = read_body(cx, local.to_def_id()) else {
            continue;
        };
        for decl in body.local_decls.iter() {
            for t in decl.ty.walk().filter_map(|a| a.as_type()) {
                if let ty::Adt(adt, _) = t.kind() {
                    add(adt.did());
                }
            }
        }
    }
    out
}

/// The path of a data type or a trait, as targets.toml names it.
fn item_path(cx: &Cx<'_, '_>, def: DefId) -> String {
    crate::names::path(cx.tcx, def)
        .map(|p| crate::names::rust_path(&p))
        .unwrap_or_else(|_| cx.tcx.def_path_str(def))
}

/// What a drop check walks: the data types already followed, and per destructor reached
/// (glue_leaves) the way to it and why the check cannot show that it runs no code.
#[derive(Default)]
struct Leaves {
    seen: HashSet<DefId>,
    found: BTreeMap<String, String>,
}

/// Adds the destructors that dropping a value of the data type def reaches, besides the
/// release of memory, the std destructors of drops.rs STD_QUIET and the drops of what its
/// type parameters stand for. A leaf is a Drop impl whose body has an effect or no MIR the
/// driver can read, named by its type, a trait object, named dyn and its trait, or a type
/// whose drop the check does not follow. A Drop impl runs before the drops of its fields, so
/// the walk goes on below a leaf.
///
/// ```text
///  Handle<T>                              leaf
///   .state  HandleState<T>
///    .receiver  oneshot::Receiver<R>      tokio::sync::oneshot::Receiver: Drop impl, no MIR
///     .inner  Option<Arc<Inner<R>>>       Option, Arc: STD_QUIET, followed into R
///      Inner<R>                           tokio::sync::oneshot::Inner: Drop impl, no MIR
///    .future  Abortable<Completion<T>>
///     Completion.1  Exclusive<Pin<Box<dyn Future>>>   dyn core::future::future::Future
/// ```
fn glue_leaves<'tcx>(
    cx: &Cx<'_, 'tcx>,
    fx: &mut Effects<'tcx>,
    def: DefId,
    via: &str,
    depth: usize,
    acc: &mut Leaves,
) -> Res<()> {
    let tcx = cx.tcx;
    if !acc.seen.insert(def) {
        return Ok(());
    }
    let adt = tcx.adt_def(def);
    let path = item_path(cx, def);
    let via = if via.is_empty() {
        path.clone()
    } else {
        format!("{via} > {path}")
    };
    if let Some(d) = adt.destructor(tcx) {
        let tenv = ty::TypingEnv::post_analysis(tcx, d.did);
        let one = fx
            .body(cx, tenv, d.did, GenericArgs::identity_for_item(tcx, d.did))
            .unwrap_or_else(Fx::effect);
        let why = match (&one.effect, one.panics.iter().next()) {
            (Some(e), _) => Some(format!("its Drop impl {e}")),
            (None, Some(p)) => Some(format!("its Drop impl can panic at {p}")),
            _ => None,
        };
        if let Some(why) = why {
            acc.found
                .entry(path.clone())
                .or_insert(format!("{via}: {why}"));
        }
    }
    let tenv = ty::TypingEnv::post_analysis(tcx, def);
    for field in adt.all_fields() {
        let t = tcx
            .type_of(field.did)
            .instantiate_identity()
            .skip_normalization();
        held_leaves(
            cx,
            fx,
            tenv,
            t,
            &format!("{via}.{}", field.name),
            depth + 1,
            acc,
        )?;
    }
    Ok(())
}

/// Adds the destructors that dropping a value of type t that a data type holds reaches
/// (glue_leaves). A type parameter or a projection of one stands for what the user of the
/// data type puts there, which the drops of that user account for.
#[allow(clippy::too_many_arguments)]
fn held_leaves<'tcx>(
    cx: &Cx<'_, 'tcx>,
    fx: &mut Effects<'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    t: Ty<'tcx>,
    via: &str,
    depth: usize,
    acc: &mut Leaves,
) -> Res<()> {
    let tcx = cx.tcx;
    if !t.needs_drop(tcx, tenv) {
        return Ok(());
    }
    if depth > 16 {
        acc.found
            .entry(t.to_string())
            .or_insert(format!("{via}: too deep to follow"));
        return Ok(());
    }
    match t.kind() {
        ty::Param(_) | ty::Alias(..) => {}
        ty::Tuple(parts) => {
            for part in parts.iter() {
                held_leaves(cx, fx, tenv, part, via, depth + 1, acc)?;
            }
        }
        ty::Array(elem, _) | ty::Slice(elem) => {
            held_leaves(cx, fx, tenv, *elem, via, depth + 1, acc)?
        }
        ty::Adt(adt, args) => {
            let path = item_path(cx, adt.did());
            let quiet = crate::drops::is_std_item(tcx, adt.did())
                && crate::drops::STD_QUIET.iter().any(|(p, _)| *p == path);
            // A Weak gives back its count and frees the allocation after the last Arc, which
            // already dropped the value (drops.rs).
            let weak = crate::drops::is_weak(tcx, adt.did());
            if !quiet && !weak {
                glue_leaves(cx, fx, adt.did(), via, depth, acc)?;
            }
            for arg in args.types().skip(usize::from(weak)) {
                held_leaves(cx, fx, tenv, arg, via, depth + 1, acc)?;
            }
        }
        ty::Dynamic(preds, ..) => {
            let name = preds
                .principal_def_id()
                .map(|d| format!("dyn {}", item_path(cx, d)))
                .unwrap_or_else(|| "dyn".to_string());
            acc.found.entry(name).or_insert(format!(
                "{via}: a trait object {t}, whose destructor is not known"
            ));
        }
        _ => {
            acc.found
                .entry(t.to_string())
                .or_insert(format!("{via}: the check does not follow its drop"));
        }
    }
    Ok(())
}

/// The destructors that the field destructors of an entry lists.
fn declared_destructors(reason: &str) -> BTreeSet<String> {
    field(reason, "destructors")
        .1
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// The line of an entry of the crate's table in the targets.toml of the extraction.
fn entry_loc(krate: &str, key: &str, pattern: &str) -> String {
    let path = std::env::var("COMMONWARE_EXTRACT_TARGETS").unwrap_or_default();
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let name = std::path::Path::new(&path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "targets.toml".to_string());
    format!("{name}:{}", line_of(&text, krate, key, pattern))
}

/// Checks every quiet_drop, no_drop and drop_models entry that names a type the crate meets:
/// the destructors that the drop glue of those types reaches (glue_leaves) must be exactly
/// the ones its field destructors lists, or extraction fails. Returns each checked entry with
/// that list. A type that a quiet_drop entry names exactly is the claim of that entry, not of
/// a pattern that also covers it.
fn drop_entries<'tcx>(
    cx: &Cx<'_, 'tcx>,
    fx: &mut Effects<'tcx>,
    krate: &str,
) -> Res<Vec<(String, String, BTreeSet<String>)>> {
    let adts = met_adts(cx);
    let mut out = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let exact: BTreeSet<&str> = cx
        .cfg
        .quiet_drop
        .iter()
        .filter(|p| !p.contains('*'))
        .map(|p| p.as_str())
        .collect();
    for (key, pattern, reason) in &cx.cfg.trusted {
        if !matches!(key.as_str(), "quiet_drop" | "no_drop" | "drop_models") {
            continue;
        }
        let by_pattern = key == "quiet_drop" && pattern.contains('*');
        let named: Vec<(&String, &DefId)> = adts
            .iter()
            .filter(|(p, _)| glob(pattern, p) && !(by_pattern && exact.contains(p.as_str())))
            .collect();
        if named.is_empty() {
            continue;
        }
        let mut acc = Leaves::default();
        for (_, def) in &named {
            glue_leaves(cx, fx, **def, "", 0, &mut acc)?;
        }
        let declared = declared_destructors(reason);
        for (leaf, why) in acc.found.iter().filter(|(l, _)| !declared.contains(*l)) {
            errors.push(format!("{}: the {key} entry {pattern} of [{krate}]: dropping {why}. List {leaf} in the field destructors of the entry, with what its drop does in the reason", entry_loc(krate, key, pattern)));
        }
        for d in declared.iter().filter(|d| !acc.found.contains_key(*d)) {
            let names: Vec<&str> = named.iter().map(|(p, _)| p.as_str()).collect();
            errors.push(format!("{}: the {key} entry {pattern} of [{krate}] lists {d} in its field destructors, which the drop glue of the types it names ({}) does not reach", entry_loc(krate, key, pattern), names.join(", ")));
        }
        out.push((key.clone(), pattern.clone(), declared));
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    Ok(out)
}

/// A Lean name as a whole identifier in text: no name character on either side.
fn mentions(text: &str, name: &str) -> bool {
    let is_name = |c: char| {
        c.is_alphanumeric() || c == '_' || c == '.' || c == '\'' || c == '\u{ab}' || c == '\u{bb}'
    };
    text.match_indices(name).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + name.len()..].chars().next();
        !before.is_some_and(is_name) && !after.is_some_and(is_name)
    })
}

/// The functions of the crate that each opaque entry whose reason starts with blocked names,
/// with how the generated Lean of the crate treats them: the opaque constants it declares for
/// them (no body a proof could unfold) and the generated declarations that call those. A name
/// it does not declare has no generated caller: a call would be a missing declaration. That no
/// declaration of the Lean library, in any module and namespace, gives one a body is check (d)
/// of Core/RestsOn.lean (blockedBodies), which reads the declarations Lean holds.
fn opaque_entries(cx: &Cx<'_, '_>, krate: &str) -> Res<Vec<(String, Vec<String>, Vec<String>)>> {
    let tcx = cx.tcx;
    let Some(out) = std::env::var_os("COMMONWARE_EXTRACT_OUT") else {
        return Ok(Vec::new());
    };
    let dir = std::path::Path::new(&out).join(krate);
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_default();
    let (decls, funs) = (read("Decls.lean"), read("Funs.lean"));
    // The top-level declarations of Funs.lean, each with its text.
    let mut tops: Vec<(String, String)> = Vec::new();
    for line in funs.lines() {
        if line.starts_with(|c: char| c.is_alphabetic()) {
            let mut words = line.split_whitespace();
            let kind = words.next().unwrap_or_default();
            let name = words.next().unwrap_or_default();
            tops.push((format!("{kind} {name}"), String::new()));
        }
        if let Some((_, text)) = tops.last_mut() {
            text.push_str(line);
            text.push('\n');
        }
    }
    let entries: Vec<&String> = cx
        .cfg
        .trusted
        .iter()
        .filter(|(k, _, r)| k == "opaque" && r.starts_with("blocked"))
        .map(|(_, p, _)| p)
        .collect();
    let mut out = Vec::new();
    for pattern in entries {
        let mut names = Vec::new();
        let mut callers: BTreeSet<String> = BTreeSet::new();
        for local in tcx.hir_crate_items(()).definitions() {
            let def = local.to_def_id();
            if !matches!(tcx.def_kind(def), DefKind::Fn | DefKind::AssocFn)
                || !glob(pattern, &item_path(cx, def))
            {
                continue;
            }
            let Ok(lean) = cx.lean_name(def) else {
                continue;
            };
            let opaque = decls.lines().any(|l| {
                l.strip_prefix("opaque ")
                    .is_some_and(|r| r.split_whitespace().next() == Some(lean.as_str()))
            });
            if opaque {
                callers.extend(
                    tops.iter()
                        .filter(|(_, text)| mentions(text, &lean))
                        .map(|(n, _)| n.clone()),
                );
                names.push(lean);
            }
        }
        out.push((pattern.clone(), names, callers.into_iter().collect()));
    }
    Ok(out)
}

/// One entry of targets.toml with what the census says about it.
struct Row {
    krate: String,
    key: String,
    pattern: String,
    reason: String,
    class: Class,
    kind: &'static str,
    check: String,
}

/// The class, the kind of HUMAN claim and the check of one entry. quiet holds the panic
/// lines the check found for a quiet_events entry it ran on.
fn classify(
    key: &str,
    pattern: &str,
    reason: &str,
    quiet: Option<&str>,
    drop: Option<&str>,
) -> (Class, &'static str, String) {
    let (class, kind, check) = KEYS
        .iter()
        .find(|(k, ..)| *k == key)
        .map(|(_, c, kind, check)| (*c, *kind, check.to_string()))
        .unwrap_or((Class::Human, "invariant", String::new()));
    let local = pattern.starts_with("commonware_");
    match key {
        "opaque" if reason.starts_with("trait") => (Class::Wiring, "", "the trait is a class generated from its declaration".into()),
        "opaque" if reason.starts_with("provided method") => (Class::Checked, "", "Core/RestsOn.lean providedDefaults (lake build): the default of each class field it names is an uninterpreted Opaque.pick, and HEADLINES.md names it on each entry whose statement reaches it".into()),
        "opaque" if reason.starts_with("blocked") => match drop {
            Some(info) => (Class::Checked, "", format!("config_check.rs: {info}")),
            None => (Class::Checkable, "hand model", "the Lean side could be shown to declare it as an opaque constant without a body, which no headline's cone needs".into()),
        },
        "quiet_events" => match (quiet, field(reason, "panics").1) {
            (None, _) => (Class::Checkable, "event panic", "the body it names was not checked in this extraction".into()),
            (Some(_), Some(p)) if !p.is_empty() => (Class::Human, "event panic", format!("{check}. Left to believe: the panics at {p} cannot happen")),
            (Some(_), _) => (class, "", check),
        },
        "quiet_drop" | "no_drop" if drop == Some("-") => (Class::Checked, "", format!("{GLUE_CHECK} reaches only the release of memory, the std destructors of drops.rs STD_QUIET and the drops of what its type parameters stand for")),
        "quiet_drop" | "no_drop" if drop.is_some() => (Class::Human, "destructor", format!("{GLUE_CHECK} reaches the destructors {} and no others. Left to believe: what the reason says of them", drop.unwrap_or_default())),
        "drop_models" if drop == Some("-") => (Class::Human, kind, format!("{check}. {GLUE_CHECK} reaches no destructor besides the release of memory. Left to believe: the model runs nothing more")),
        "drop_models" if drop.is_some() => (Class::Human, kind, format!("{check}. {GLUE_CHECK} reaches the destructors {} and no others. Left to believe: the model does what they do", drop.unwrap_or_default())),
        "erase" | "erase_params" if local => (Class::Checkable, "observability", "the effects check of config_check.rs on the MIR of the crate's own items".into()),
        _ => (class, kind, check),
    }
}

/// What the drop check confirms of a quiet_drop, no_drop or drop_models entry. Extraction
/// fails when it does not hold.
const GLUE_CHECK: &str =
    "config_check.rs: the drop glue of each type it names, as rustc builds it,";

/// The line of targets.toml that holds the entry, within the table of its crate and the
/// list of its key.
fn line_of(targets: &str, krate: &str, key: &str, pattern: &str) -> usize {
    let mut table = "";
    let mut list = "";
    for (n, line) in targets.lines().enumerate() {
        let t = line.trim();
        if let Some(name) = t.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            table = name.trim();
            list = "";
            continue;
        }
        if let Some((k, _)) = t.split_once('=') {
            let k = k.trim();
            if !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                list = k;
            }
        }
        if table == krate && list == key && line.contains(&format!("\"{pattern}")) {
            return n + 1;
        }
    }
    0
}

/// The section of TRUSTED-RULES.md on targets.toml: every entry by class, the HUMAN ones by
/// kind of claim. An entry of a glob list that matched no item in the extraction whose
/// counts stats holds is an error.
pub fn page(targets: &str, stats: &str) -> Result<String, String> {
    let cfgs = crate::config::parse(targets)?;
    let mut hits: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    let mut quiet: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut measured: BTreeSet<String> = BTreeSet::new();
    let mut drops: BTreeMap<(String, String, String), String> = BTreeMap::new();
    for line in stats.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            [krate, "cfg", "hit", key, pattern, n, _] => {
                measured.insert(krate.to_string());
                *hits
                    .entry((krate.to_string(), key.to_string(), pattern.to_string()))
                    .or_default() += n.parse::<usize>().unwrap_or(0);
            }
            [krate, "cfg", "quiet", pattern, panics] => {
                quiet.insert((krate.to_string(), pattern.to_string()), panics.to_string());
            }
            [krate, "cfg", "drop", key, pattern, why] => {
                drops.insert(
                    (krate.to_string(), key.to_string(), pattern.to_string()),
                    why.to_string(),
                );
            }
            [krate, "cfg", "opaque", pattern, names, callers] => {
                let info = if *names == "-" {
                    "no generated code calls it, so the generated Lean declares nothing: a call would be a missing declaration. Core/RestsOn.lean blockedBodies (lake build): no declaration of the Lean library gives it a body".to_string()
                } else {
                    format!(
                        "the generated Lean declares {names} as opaque constants, with no body a proof could unfold. Generated callers: {callers}. Core/RestsOn.lean blockedBodies (lake build): no declaration of the Lean library gives one a body. HEADLINES.md names each headline whose statement reaches one"
                    )
                };
                drops.insert(
                    (krate.to_string(), "opaque".to_string(), pattern.to_string()),
                    info,
                );
            }
            _ => {}
        }
    }
    let mut rows: Vec<Row> = Vec::new();
    let mut dead: Vec<String> = Vec::new();
    for (krate, cfg) in &cfgs {
        let wiring = [
            ("roots", &cfg.roots),
            ("imports", &cfg.imports),
            ("type_imports", &cfg.type_imports),
            ("memory", &cfg.memory),
        ];
        let mut entries: Vec<(String, String, String)> = Vec::new();
        for (key, list) in wiring {
            entries.extend(
                list.iter()
                    .map(|p| (key.to_string(), p.clone(), String::new())),
            );
        }
        for (key, pattern) in glob_entries(cfg)
            .into_iter()
            .filter(|(k, _)| GLOB_KEYS.contains(k))
        {
            entries.push((key.to_string(), pattern.to_string(), String::new()));
        }
        entries.extend(cfg.trusted.iter().cloned());
        for (key, pattern, reason) in entries {
            let globbed =
                GLOB_KEYS.contains(&key.as_str()) || crate::config::TRUSTED.contains(&key.as_str());
            // A star in the crate name could match the items of any crate.
            let krate_part = pattern.split("::").next().unwrap_or_default();
            if globbed && !pattern.starts_with('<') && krate_part.contains('*') {
                dead.push(format!("targets.toml:{}: the {key} entry {pattern} of [{krate}] has a wildcard in its crate name, so it could match the items of any crate: name the crate", line_of(targets, krate, &key, &pattern)));
            }
            if globbed
                && measured.contains(krate)
                && hits
                    .get(&(krate.clone(), key.clone(), pattern.clone()))
                    .copied()
                    .unwrap_or(0)
                    == 0
            {
                dead.push(format!("targets.toml:{}: the {key} entry {pattern} of [{krate}] matches no item that the extraction of {krate} meets: delete it", line_of(targets, krate, &key, &pattern)));
            }
            let q = quiet
                .get(&(krate.clone(), pattern.clone()))
                .map(|s| s.as_str());
            let d = drops
                .get(&(krate.clone(), key.clone(), pattern.clone()))
                .map(|s| s.as_str());
            let (class, kind, check) = classify(&key, &pattern, &reason, q, d);
            rows.push(Row {
                krate: krate.clone(),
                key,
                pattern,
                reason,
                class,
                kind,
                check,
            });
        }
    }
    if !dead.is_empty() {
        return Err(dead.join("\n"));
    }
    let cell = |s: &str| s.replace('|', "/");
    let count = |c: Class| rows.iter().filter(|r| r.class == c).count();
    let mut out = String::new();
    out.push_str("\n## Entries of targets.toml (config_check.rs)\n\nEvery entry of targets.toml in one class, by what a reviewer must believe for it. WIRING selects or\nwires code and claims nothing about Rust. CHECKED claims what a check of the build confirms: the\nbuild fails when it is false. CHECKABLE claims what a check on MIR, types or the crate graph\ncould confirm, which does not run yet. HUMAN claims behaviour that the compiler does not show.\nAn entry of a list that matches no item in the extraction is an error.\n\n");
    out.push_str("| class | entries |\n| --- | --- |\n");
    for c in [
        Class::Wiring,
        Class::Checked,
        Class::Checkable,
        Class::Human,
    ] {
        let _ = writeln!(out, "| {} | {} |", c.name(), count(c));
    }
    let _ = writeln!(out, "| all | {} |", rows.len());
    out.push_str(
        "\n| list | WIRING | CHECKED | CHECKABLE | HUMAN |\n| --- | --- | --- | --- | --- |\n",
    );
    let keys: BTreeSet<&str> = rows.iter().map(|r| r.key.as_str()).collect();
    for key in keys {
        let n = |c: Class| rows.iter().filter(|r| r.key == key && r.class == c).count();
        let _ = writeln!(
            out,
            "| {key} | {} | {} | {} | {} |",
            n(Class::Wiring),
            n(Class::Checked),
            n(Class::Checkable),
            n(Class::Human)
        );
    }
    out.push_str("\n### HUMAN, by kind of claim\n\nEach kind with the sentence a reviewer must believe for each of its entries, and each entry\nwith its reason.\n");
    for (kind, sentence) in KINDS {
        let mine: Vec<&Row> = rows
            .iter()
            .filter(|r| r.class == Class::Human && r.kind == *kind)
            .collect();
        if mine.is_empty() {
            continue;
        }
        let _ = write!(
            out,
            "\n#### {kind} ({})\n\n{sentence}\n\n| crate | list | pattern | reason | what checks part of it |\n| --- | --- | --- | --- | --- |\n",
            mine.len()
        );
        for r in mine {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                r.krate,
                r.key,
                cell(&r.pattern),
                cell(field(&r.reason, "").0),
                cell(&r.check)
            );
        }
    }
    out.push_str("\n### CHECKABLE\n\n| crate | list | pattern | reason | the check that would confirm it |\n| --- | --- | --- | --- | --- |\n");
    for r in rows.iter().filter(|r| r.class == Class::Checkable) {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            r.krate,
            r.key,
            cell(&r.pattern),
            cell(field(&r.reason, "").0),
            cell(&r.check)
        );
    }
    out.push_str("\n### CHECKED\n\n| crate | list | pattern | reason | check |\n| --- | --- | --- | --- | --- |\n");
    for r in rows.iter().filter(|r| r.class == Class::Checked) {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            r.krate,
            r.key,
            cell(&r.pattern),
            cell(field(&r.reason, "").0),
            cell(&r.check)
        );
    }
    out.push_str("\n### WIRING\n\n| list | entries | what an entry does |\n| --- | --- | --- |\n");
    let wkeys: BTreeSet<&str> = rows
        .iter()
        .filter(|r| r.class == Class::Wiring)
        .map(|r| r.key.as_str())
        .collect();
    for key in wkeys {
        let mine: Vec<&Row> = rows
            .iter()
            .filter(|r| r.class == Class::Wiring && r.key == key)
            .collect();
        let what = mine.first().map(|r| r.check.clone()).unwrap_or_default();
        let _ = writeln!(out, "| {key} | {} | {} |", mine.len(), cell(&what));
    }
    Ok(out)
}
