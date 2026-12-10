//! Reads targets.toml. Only the subset the file uses is accepted.
//!
//! ```text
//! [crate_name]
//! roots  = ["glob", ...]
//! opaque = ["glob | reason", ...]
//! unsafe_models = ["glob | reason", ...]
//! erase  = ["glob | reason", ...]
//! events = ["glob", ...]
//! quiet_events = ["glob | reason", ...]
//! erase_params = ["glob | reason", ...]
//! quiet_drop = ["glob | reason", ...]
//! cells  = ["glob | reason", ...]
//! holders = ["glob | reason", ...]
//! forwards = ["glob | reason", ...]
//! tickets = ["glob | reason", ...]
//! no_drop = ["glob | reason", ...]
//! drop_models = ["glob | reason", ...]
//! imports = ["Lean.Module", ...]
//! base = ["glob", ...]
//! type_imports = ["Lean.Module", ...]
//! memory = ["raw", "bytes", "arc", "weak"]
//! counted_arcs = ["glob | reason", ...]
//! uncounted_arc_drops = ["glob | reason", ...]
//! dyn_futures = ["glob", ...]
//! unwind_edges = ["glob", ...]
//! sync_lent = ["glob", ...]
//! unknown_drops = ["glob | reason", ...]
//! erased_objects = ["glob | reason", ...]
//! seqcst_sites = ["glob | reason", ...]
//! weak = ["glob | reason", ...]
//! atomic_cells = ["glob | reason", ...]
//! shared_heads = ["glob | reason", ...]
//! value_cells = ["glob | reason", ...]
//! shared_reads = ["glob | reason", ...]
//! ```
//!
//! Every entry of a list that changes what the generated code means (TRUSTED, below) carries
//! a reason after " | ", and a missing or empty one is an error. The reasons are printed on
//! the trust page (TRUSTED-RULES.md). roots, imports, base, type_imports, memory, events,
//! dyn_futures, unwind_edges and sync_lent select and wire code and need none.

use std::collections::BTreeMap;

/// The extraction settings of one crate.
#[derive(Default, Debug, Clone)]
pub struct CrateConfig {
    pub roots: Vec<String>,
    pub opaque: Vec<String>,
    pub erase: Vec<String>,
    /// Def-path globs of functions whose erased events may be enabled: one oracle answer
    /// decides it, and the effects of the event's arguments run when it is (erase.rs).
    pub events: Vec<String>,
    /// Def-path globs of functions whose code that runs only when an erased event is enabled
    /// is skipped, each with the reason that skipping it loses nothing (erase.rs).
    pub quiet_events: Vec<String>,
    /// Def-path globs of erased callees that may take a value the effect half of the gate
    /// refuses (a type parameter, a trait object, a cell), each with the reason that what the
    /// callee does with it changes no modelled state (erase.rs erased_args).
    pub erase_params: Vec<String>,
    /// Lean modules that the generated Types.lean imports besides Core and Std.
    pub imports: Vec<String>,
    /// Def-path globs of data types that go to Base.lean, with the types they need. A hand
    /// model that uses one of them imports that file.
    pub base: Vec<String>,
    /// Hand-model modules that Types.lean imports, because they use base types and the
    /// other types of the crate use them. Their names get no stub.
    pub type_imports: Vec<String>,
    /// Why each opaque pattern is opaque, in the order of opaque. Empty when not given.
    pub opaque_reasons: Vec<String>,
    /// Def-path globs of unsafe functions that may be called. Each has a hand model that
    /// turns its safety condition into an assertion.
    pub unsafe_models: Vec<String>,
    /// Def-path globs of data types whose destructor only releases memory and drops its
    /// contents, besides those of core, alloc and std.
    pub quiet_drop: Vec<String>,
    /// The reason of each quiet_drop entry, empty when it has none. A type with a Drop impl
    /// of its own, or a field whose drop runs code, needs an entry that names it exactly and
    /// gives a reason (drops.rs).
    pub quiet_drop_reasons: Vec<String>,
    /// Def-path globs of data types that hold a cell (state that can change behind a
    /// shared reference) and whose Lean model does not copy that state.
    pub cells: Vec<String>,
    /// Def-path globs of data types whose Lean model is a handle to a cell of the world that
    /// holds a value of their last type argument, besides the locks and atomics of
    /// Std/Sync.lean (cells.rs).
    pub holders: Vec<String>,
    /// Def-path globs of traits whose impl for &mut T calls the same method on T for every
    /// method (forward.rs).
    pub forwards: Vec<String>,
    /// Def-path globs of future types whose await reads one reply that the world stores.
    /// Copies of such a future agree, and a read issues nothing.
    pub tickets: Vec<String>,
    /// Def-path globs of data types whose drop runs no code the model could observe,
    /// whatever they contain.
    pub no_drop: Vec<String>,
    /// Def-path globs of data types whose drop is a model of its own: Type.drop.
    pub drop_models: Vec<String>,
    /// The meaning of raw memory (raw.rs) is on for this crate: "raw" for raw pointers,
    /// allocations and references made from them, "bytes" also for bytes::Bytes, "arc" for
    /// the Arc that counts its references (arcs.rs). "weak" puts the atomics of the crate on
    /// the weak memory (weak.rs).
    pub memory: Vec<String>,
    /// Def-path globs of content types whose Arc counts although their drop runs no code,
    /// because code observes their sharing (arcs.rs).
    pub counted_arcs: Vec<String>,
    /// Def-path globs of the functions and data types in which an Arc or Rc that does not
    /// count may hold a content whose drop runs code, each with the reason (arcs.rs
    /// uncounted). Every other such Arc is refused.
    pub uncounted_arc_drops: Vec<String>,
    /// Def-path globs of functions whose unsizing of an async block to dyn Future makes a
    /// stored future (dynfut.rs). With any entry, every dyn Future of the crate is a
    /// Commonware.DynFut, data that a cell can hold (Core/DynFut.lean).
    pub dyn_futures: Vec<String>,
    /// Def-path globs of functions whose unwind edges run rustc's cleanup drops when a call,
    /// an assert or a drop panics (drops_gen.rs unwinds). The closures and coroutines of a
    /// function follow it. Every other body ends at a panic without them (TRUST.md).
    pub unwind_edges: Vec<String>,
    /// Def-path globs of functions that take the drops of a caller as lent (drops_gen.rs
    /// takes_sync_lent): a caller whose unwind edge drops a value the call borrows by &mut
    /// hands them over, and the function runs them at each of its unwind edges on the value
    /// as it left it. A call of a function no entry names is refused at such an edge.
    pub sync_lent: Vec<String>,
    /// Def-path globs of data types whose destructor stays the uninterpreted one, each with
    /// the reason (drops.rs drop_impls). A destructor that reaches such a type through a
    /// field does not wait for an instance of its Drop impl.
    pub unknown_drops: Vec<String>,
    /// Def-path globs of erased traits whose trait objects code that the model deletes may
    /// take, each with the reason that every impl of the trait is free of effects (gate.rs
    /// erased_trait_object).
    pub erased_objects: Vec<String>,
    /// Def-path globs of functions whose SeqCst atomic accesses a crate with the weak switch
    /// may emit (weak.rs). Every other such access is refused.
    pub seqcst_sites: Vec<String>,
    /// In a crate with the switch weak, def-path globs of the functions whose atomic accesses
    /// are weak operations (weak.rs). An access in a function under neither this list nor
    /// atomic_cells, or under both, is a hard error.
    pub weak_sites: Vec<String>,
    /// In a crate with the switch weak, def-path globs of the functions whose atomic accesses
    /// stay operations on cells (Core/Sync.lean).
    pub atomic_cells: Vec<String>,
    /// Def-path globs of impls whose Lean instance may share its head with the instance of
    /// another impl, each with the reason that the two mean the same (overlap.rs).
    pub shared_heads: Vec<String>,
    /// Def-path globs of data types that hold cells and whose Lean model holds their whole
    /// state by value. A call that gets such a value by shared reference is refused unless
    /// shared_reads lists the callee (poll.rs shared_reads).
    pub value_cells: Vec<String>,
    /// Def-path globs of functions that take a value of a type under value_cells by shared
    /// reference and only read it.
    pub shared_reads: Vec<String>,
    /// Every entry of a TRUSTED list: the key, the pattern and the reason, in file order.
    pub trusted: Vec<(String, String, String)>,
}

/// The lists whose entries change what the generated code means. Each entry needs a reason.
pub const TRUSTED: &[&str] = &[
    "opaque",
    "unsafe_models",
    "erase",
    "quiet_events",
    "erase_params",
    "quiet_drop",
    "cells",
    "holders",
    "forwards",
    "tickets",
    "no_drop",
    "drop_models",
    "counted_arcs",
    "uncounted_arc_drops",
    "unknown_drops",
    "erased_objects",
    "seqcst_sites",
    "weak",
    "atomic_cells",
    "shared_heads",
    "value_cells",
    "shared_reads",
];

impl CrateConfig {
    /// Raw pointers and the rows of raw.rs are translated.
    pub fn raw(&self) -> bool {
        self.memory.iter().any(|m| m == "raw")
    }

    /// bytes::Bytes is the value of Std/BytesRaw.lean.
    pub fn raw_bytes(&self) -> bool {
        self.memory.iter().any(|m| m == "bytes")
    }

    /// An Arc whose content drops code or is listed under counted_arcs is the Arc of
    /// Std/Arc.lean.
    pub fn arc_count(&self) -> bool {
        self.memory.iter().any(|m| m == "arc")
    }

    /// The atomics of the crate are on the weak memory where the lists weak and atomic_cells
    /// say so, function by function, and each weak access takes its ordering (weak.rs,
    /// Core/WeakSync.lean).
    pub fn weak(&self) -> bool {
        self.memory.iter().any(|m| m == "weak")
    }

    /// The Std modules that define what the memory switches and stored futures translate to.
    /// The generated files import them, and their names count as provided.
    pub fn memory_imports(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        // The rows of raw memory (raw_rows.rs), with Core/RawUninit.lean below them.
        if self.raw() {
            out.push("Commonware.Std.BytesRaw");
            // The destructors of core's raw-memory types (LayoutError), which the rows return.
            out.push("Commonware.Std.RawDrops");
        }
        // The rows of bytes::BytesMut (raw_bytes.rs).
        if self.raw_bytes() {
            out.push("Commonware.Std.BytesMutRaw");
        }
        // The counted Arc and Weak (arcs.rs).
        if self.arc_count() {
            out.push("Commonware.Std.Arc");
        }
        // The weak operations of the atomics (weak.rs).
        if self.weak() {
            out.push("Commonware.Core.WeakSync");
        }
        // The destructor of a stored future (dynfut.rs).
        if !self.dyn_futures.is_empty() {
            out.push("Commonware.Std.DynFut");
        }
        out
    }
}

/// Parses the configuration text. Any construct outside the subset is an error.
pub fn parse(text: &str) -> Result<BTreeMap<String, CrateConfig>, String> {
    let mut out: BTreeMap<String, CrateConfig> = BTreeMap::new();
    let mut table: Option<String> = None;
    // Key and collected items of an array that is still open.
    let mut open: Option<(String, Vec<String>)> = None;
    for (n, raw) in text.lines().enumerate() {
        let err = |m: &str| format!("targets.toml:{}: {}", n + 1, m);
        let line = strip_comment(raw).trim().to_string();
        if line.is_empty() {
            continue;
        }
        let mut rest = line.as_str();
        if open.is_none() {
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                table = Some(name.trim().to_string());
                out.entry(name.trim().to_string()).or_default();
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| err("expected key = [..]"))?;
            let value = value.trim();
            rest = value
                .strip_prefix('[')
                .ok_or_else(|| err("value must be an array"))?;
            open = Some((key.trim().to_string(), Vec::new()));
            // Borrow of line ends here, rest points into it.
            let rest_owned = rest.to_string();
            finish_items(&rest_owned, &mut open, &mut table, &mut out).map_err(|m| err(&m))?;
            continue;
        }
        finish_items(rest, &mut open, &mut table, &mut out).map_err(|m| err(&m))?;
    }
    if open.is_some() {
        return Err("targets.toml: unterminated array".into());
    }
    for (name, cfg) in &out {
        if !cfg.weak() && !(cfg.weak_sites.is_empty() && cfg.atomic_cells.is_empty()) {
            return Err(format!(
                "targets.toml: [{name}] lists weak or atomic_cells without the memory switch weak"
            ));
        }
    }
    Ok(out)
}

fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_str = !in_str,
            '#' if !in_str => return &line[..i],
            _ => {}
        }
    }
    line
}

/// Consumes quoted items from `rest`. Closes the open array at `]`.
fn finish_items(
    rest: &str,
    open: &mut Option<(String, Vec<String>)>,
    table: &mut Option<String>,
    out: &mut BTreeMap<String, CrateConfig>,
) -> Result<(), String> {
    let mut rest = rest.trim();
    loop {
        rest = rest.trim_start_matches(|c: char| c == ',' || c.is_whitespace());
        if rest.is_empty() {
            return Ok(());
        }
        if let Some(after) = rest.strip_prefix(']') {
            if !after.trim().is_empty() {
                return Err("text after ]".into());
            }
            let (key, items) = open.take().expect("open array");
            let name = table.as_ref().ok_or("array outside a table")?;
            let cfg = out.get_mut(name).expect("table exists");
            // An entry of a trusted list is a pattern, " | " and a reason that is not empty.
            let mut pairs = Vec::new();
            if TRUSTED.contains(&key.as_str()) {
                for item in &items {
                    let (pattern, reason) = item
                        .split_once('|')
                        .map(|(p, r)| (p.trim(), r.trim()))
                        .unwrap_or((item.trim(), ""));
                    if reason.is_empty() {
                        return Err(format!(
                            "{key} entry '{item}' has no reason: write it as 'pattern | reason'"
                        ));
                    }
                    cfg.trusted
                        .push((key.clone(), pattern.to_string(), reason.to_string()));
                    pairs.push((pattern.to_string(), reason.to_string()));
                }
            }
            let patterns: Vec<String> = pairs.iter().map(|(p, _)| p.clone()).collect();
            match key.as_str() {
                "roots" => cfg.roots = items,
                "opaque" => {
                    for (pattern, reason) in pairs {
                        cfg.opaque.push(pattern);
                        cfg.opaque_reasons.push(reason);
                    }
                }
                "unsafe_models" => cfg.unsafe_models = patterns,
                "quiet_drop" => {
                    for (pattern, reason) in pairs {
                        cfg.quiet_drop.push(pattern);
                        cfg.quiet_drop_reasons.push(reason);
                    }
                }
                "cells" => cfg.cells = patterns,
                "tickets" => cfg.tickets = patterns,
                "no_drop" => cfg.no_drop = patterns,
                "holders" => cfg.holders = patterns,
                "forwards" => cfg.forwards = patterns,
                "counted_arcs" => cfg.counted_arcs = patterns,
                "uncounted_arc_drops" => cfg.uncounted_arc_drops = patterns,
                "dyn_futures" => cfg.dyn_futures = items,
                "unwind_edges" => cfg.unwind_edges = items,
                "sync_lent" => cfg.sync_lent = items,
                "unknown_drops" => cfg.unknown_drops = patterns,
                "erased_objects" => cfg.erased_objects = patterns,
                "seqcst_sites" => cfg.seqcst_sites = patterns,
                "weak" => cfg.weak_sites = patterns,
                "atomic_cells" => cfg.atomic_cells = patterns,
                "shared_heads" => cfg.shared_heads = patterns,
                "value_cells" => cfg.value_cells = patterns,
                "shared_reads" => cfg.shared_reads = patterns,
                "drop_models" => cfg.drop_models = patterns,
                "erase" => cfg.erase = patterns,
                "events" => cfg.events = items,
                "quiet_events" => cfg.quiet_events = patterns,
                "erase_params" => cfg.erase_params = patterns,
                "imports" => cfg.imports = items,
                "base" => cfg.base = items,
                "type_imports" => cfg.type_imports = items,
                "memory" => {
                    if let Some(bad) = items
                        .iter()
                        .find(|i| !matches!(i.as_str(), "raw" | "bytes" | "arc" | "weak"))
                    {
                        return Err(format!("unknown memory switch {bad}"));
                    }
                    if items.iter().any(|i| i == "bytes") && !items.iter().any(|i| i == "raw") {
                        return Err("memory switch bytes needs raw".into());
                    }
                    cfg.memory = items;
                }
                other => return Err(format!("unknown key {other}")),
            }
            return Ok(());
        }
        let body = rest.strip_prefix('"').ok_or("expected a quoted string")?;
        let end = body.find('"').ok_or("unterminated string")?;
        open.as_mut()
            .expect("open array")
            .1
            .push(body[..end].to_string());
        rest = &body[end + 1..];
    }
}

/// Matches text against pattern, where a star stands for any run of characters.
pub fn glob(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    // Two-pointer match that backtracks to the last star.
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while j < t.len() {
        if i < p.len() && p[i] == b'*' {
            star = Some((i, j));
            i += 1;
        } else if i < p.len() && p[i] == t[j] {
            i += 1;
            j += 1;
        } else if let Some((si, sj)) = star {
            i = si + 1;
            j = sj + 1;
            star = Some((si, sj + 1));
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == b'*')
}

/// True when any pattern matches. Every pattern that matches is noted (config_check.rs).
pub fn any_glob(patterns: &[String], text: &str) -> bool {
    patterns.iter().fold(false, |any, p| {
        crate::config_check::seen(p, text, glob(p, text)) || any
    })
}
