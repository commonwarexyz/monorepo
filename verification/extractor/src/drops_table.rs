//! Session 1 of the drops check (drops2.rs): rustc's own drop elaboration of every body of a
//! crate, written as a table keyed by built MIR locations.
//!
//! ```text
//!  mir_built --tag--> mir_promoted --clone, yield type cleared--> analysis-to-runtime passes
//!                          |                                      = elab: drops elaborated,
//!                          |                                        yields kept
//!                          +--the real query--> ElaborateDrops .. StateTransform = real, shim
//!  self-check: elab and real decide every drop and flag alike, by tag (hard error if not)
//!  table: per built location, rustc's flag sets and the elaborated form of each drop
//! ```
//!
//! A tag puts each built statement and terminator in a source scope of its own. Every statement
//! and block a pass derives from one carries its source info, so the tag joins elab to built
//! MIR. Tags change what the MIR lints see, so this runs in a compiler session of its own with
//! lints capped, and the extraction session reads mir_built untouched.
//!
//! ```text
//!  B path              a body, by def_path_str
//!  N blocks locals     its built MIR: block and local counts
//!  S bb i:flag=v .. | flag=v ..
//!                      rustc's flag sets in built block bb, in order, outside any drop: each
//!                      before built statement i (before the terminator when i is the
//!                      statement count), then those after its terminator
//!  D bb place tree     the elaborated form of the built drop of place that ends block bb
//!  Y bb b1,b2,..       a built yield: the blocks of its drop path, in order
//!  W bb c1,c2,..       a built call, drop or assert whose unwind edge leads to cleanup block
//!                      c1: the cleanup blocks of the chain from there to its resume, in order
//!  C bb place tree     the elaborated form of the built drop of place that ends cleanup block
//!                      bb, which runs while a panic unwinds
//!  M bb place src      cleanup block bb moves src into place (the new value of a drop and
//!                      replace whose drop of the old value panicked)
//!  X bb place          a built call of core::mem::drop that ends block bb, and what it drops
//!  R local place       a reference local assigned once, to a borrow of place
//!  tree   d place | c | s flag v | f flag { tree } { tree } | v place n arm ..
//!         d drops place, c frees a Box, s sets a flag, f tests a flag (false arm first),
//!         v tests the variant of place: arm = variant,.. { tree } or * { tree }
//!  place  local, then * for a deref, .i for a field, @v for a variant, ? for an index
//! ```

use rustc_data_structures::steal::Steal;
use rustc_hir::def::DefKind;
use rustc_index::IndexVec;
use rustc_middle::{
    mir::*,
    ty::{self, TyCtxt, TypeVisitableExt},
};
use rustc_span::def_id::LocalDefId;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Write as _,
    sync::{Mutex, OnceLock},
};

/// The built location a tag stands for.
#[derive(Clone, Copy)]
struct Loc {
    bb: usize,
    idx: usize,
    term: bool,
}

type Tags = HashMap<u32, Loc>;

fn fresh<'tcx>(
    scopes: &mut IndexVec<SourceScope, SourceScopeData<'tcx>>,
    si: SourceInfo,
) -> SourceScope {
    let old = &scopes[si.scope];
    let data = SourceScopeData {
        span: old.span,
        parent_scope: Some(si.scope),
        inlined: None,
        inlined_parent_scope: old.inlined_parent_scope,
        local_data: old.local_data.clone(),
    };
    scopes.push(data)
}

/// Puts every statement and terminator of the body in a scope of its own, a child of its scope.
fn tag(body: &mut Body<'_>) -> Tags {
    let mut map = Tags::new();
    let Body {
        basic_blocks,
        source_scopes,
        ..
    } = body;
    for (bb, data) in basic_blocks.as_mut().iter_enumerated_mut() {
        let n = data.statements.len();
        for (i, s) in data.statements.iter_mut().enumerate() {
            let new = fresh(source_scopes, s.source_info);
            s.source_info.scope = new;
            map.insert(
                new.as_u32(),
                Loc {
                    bb: bb.as_usize(),
                    idx: i,
                    term: false,
                },
            );
        }
        if let Some(t) = data.terminator.as_mut() {
            let new = fresh(source_scopes, t.source_info);
            t.source_info.scope = new;
            map.insert(
                new.as_u32(),
                Loc {
                    bb: bb.as_usize(),
                    idx: n,
                    term: true,
                },
            );
        }
    }
    map
}

/// A place as both sessions write it: local, then * . @, [l] for an index by local l, and ?
/// for any other projection.
pub fn canon(p: &Place<'_>) -> String {
    let mut s = format!("{}", p.local.as_u32());
    for e in p.projection.iter() {
        match e {
            ProjectionElem::Deref => s.push('*'),
            ProjectionElem::Field(f, _) => {
                let _ = write!(s, ".{}", f.as_u32());
            }
            ProjectionElem::Downcast(_, v) => {
                let _ = write!(s, "@{}", v.as_u32());
            }
            ProjectionElem::Index(l) => {
                let _ = write!(s, "[{}]", l.as_u32());
            }
            _ => s.push('?'),
        }
    }
    s
}

/// The drop flags of an elaborated body: bool locals that the elaboration added.
fn is_flag(elab: &Body<'_>, n_orig: usize, p: &Place<'_>) -> bool {
    p.projection.is_empty()
        && p.local.as_usize() >= n_orig
        && elab.local_decls[p.local].ty.is_bool()
}

fn const_bool(rv: &Rvalue<'_>) -> Option<bool> {
    match rv {
        Rvalue::Use(Operand::Constant(c), ..) => c.const_.try_to_bool(),
        _ => None,
    }
}

/// The block that start leads to through blocks with no effect: only storage markers and nops
/// before a goto.
fn resolve(body: &Body<'_>, mut bb: BasicBlock) -> BasicBlock {
    for _ in 0..body.basic_blocks.len() {
        let data = &body.basic_blocks[bb];
        let quiet = data.statements.iter().all(|s| {
            matches!(
                s.kind,
                StatementKind::StorageLive(_) | StatementKind::StorageDead(_) | StatementKind::Nop
            )
        });
        match &data.terminator().kind {
            TerminatorKind::Goto { target, .. } if quiet => bb = *target,
            _ => return bb,
        }
    }
    bb
}

/// The elaborated form of one built drop: the blocks whose terminator has its tag, cleanup blocks
/// for a drop of a cleanup block and the others otherwise.
struct Dag<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    elab: &'a Body<'tcx>,
    n_orig: usize,
    t: u32,
    blocks: HashSet<BasicBlock>,
    /// Box pointer temps of an open drop of a Box, as the place of the box contents.
    boxes: HashMap<Local, String>,
    /// Discriminant temps, as the place whose variant they hold.
    discrs: HashMap<Local, Place<'tcx>>,
}

impl<'a, 'tcx> Dag<'a, 'tcx> {
    fn new(tcx: TyCtxt<'tcx>, elab: &'a Body<'tcx>, n_orig: usize, t: u32, cleanup: bool) -> Self {
        let mut d = Dag {
            tcx,
            elab,
            n_orig,
            t,
            blocks: HashSet::new(),
            boxes: HashMap::new(),
            discrs: HashMap::new(),
        };
        let mut assigns = Vec::new();
        for (bb, data) in elab.basic_blocks.iter_enumerated() {
            if data.is_cleanup != cleanup || data.terminator().source_info.scope.as_u32() != t {
                continue;
            }
            d.blocks.insert(bb);
            for s in data
                .statements
                .iter()
                .filter(|s| s.source_info.scope.as_u32() == t)
            {
                if let StatementKind::Assign(a) = &s.kind {
                    assigns.push(&**a);
                }
            }
        }
        // The pointer temps of a Box, which ElaborateBoxDerefs puts in front of each deref of a
        // Box. An open drop of a Box reads the pointer the same way. *_p is written as the
        // contents of the box:
        //
        //  _a = copy box
        //  _p = copy (_a.0: BoxRaw) as *const T
        //  drop((*_p).f)
        let mut copies: HashMap<Local, String> = HashMap::new();
        for (dst, rv) in &assigns {
            if let (Some(l), Rvalue::Use(Operand::Copy(p) | Operand::Move(p), ..)) =
                (dst.as_local(), rv)
            {
                if l.as_usize() >= n_orig {
                    copies.insert(l, canon(p));
                }
            }
        }
        for (dst, rv) in &assigns {
            match rv {
                Rvalue::Cast(_, Operand::Copy(src) | Operand::Move(src), _)
                    if dst.local.as_usize() >= n_orig =>
                {
                    let base = copies
                        .get(&src.local)
                        .cloned()
                        .unwrap_or_else(|| src.local.as_u32().to_string());
                    d.boxes.insert(dst.local, format!("{base}*"));
                }
                Rvalue::Discriminant(p) => {
                    d.discrs.insert(dst.local, *p);
                }
                _ => {}
            }
        }
        d
    }

    fn key(&self, place: &Place<'tcx>) -> String {
        match self.boxes.get(&place.local) {
            Some(b) if place.projection.first() == Some(&ProjectionElem::Deref) => {
                let rest = canon(place);
                let rest = rest
                    .trim_start_matches(|c: char| c.is_ascii_digit())
                    .trim_start_matches('*');
                format!("{b}{rest}")
            }
            _ => canon(place),
        }
    }

    /// Blocks of the drop reachable from b.
    fn reach(&self, b: BasicBlock) -> HashSet<BasicBlock> {
        let mut seen = HashSet::new();
        let mut st = vec![b];
        while let Some(x) = st.pop() {
            if !self.blocks.contains(&x) || !seen.insert(x) {
                continue;
            }
            st.extend(self.elab.basic_blocks[x].terminator().successors());
        }
        seen
    }

    /// The tree from start up to stop.
    fn walk(
        &self,
        start: BasicBlock,
        stop: Option<BasicBlock>,
        out: &mut String,
        depth: usize,
    ) -> Result<(), String> {
        if depth > 64 {
            return Err("too deep".into());
        }
        let mut cur = start;
        for _ in 0..=self.elab.basic_blocks.len() {
            if Some(cur) == stop || !self.blocks.contains(&cur) {
                return Ok(());
            }
            let data = &self.elab.basic_blocks[cur];
            // A statement with another tag is code of that built location, which a pass merged
            // into the block: flag sets among them are written under S.
            for s in data
                .statements
                .iter()
                .filter(|s| s.source_info.scope.as_u32() == self.t)
            {
                match &s.kind {
                    StatementKind::Assign(a) => {
                        let (dst, rv) = &**a;
                        if is_flag(self.elab, self.n_orig, dst) {
                            let v = const_bool(rv)
                                .ok_or("a drop flag set to a value that is not a constant")?;
                            let _ = write!(out, " s {} {}", dst.local.as_u32(), v as u8);
                        } else if !(matches!(rv, Rvalue::Discriminant(_) | Rvalue::Ref(..))
                            || self.boxes.contains_key(&dst.local)
                            || (dst.local.as_usize() >= self.n_orig
                                && matches!(rv, Rvalue::Use(..))))
                        {
                            return Err(format!("an elaborated drop holds the statement {s:?}"));
                        }
                    }
                    StatementKind::StorageLive(_)
                    | StatementKind::StorageDead(_)
                    | StatementKind::Nop => {}
                    other => {
                        return Err(format!("an elaborated drop holds the statement {other:?}"));
                    }
                }
            }
            let term = data.terminator();
            match &term.kind {
                TerminatorKind::Drop { place, target, .. } => {
                    let _ = write!(out, " d {}", self.key(place));
                    cur = *target;
                }
                TerminatorKind::Goto { target, .. } => cur = *target,
                // The Drop impl of Box after an open drop of its contents: it frees the memory.
                TerminatorKind::Call {
                    func,
                    target: Some(target),
                    ..
                } if self.box_drop(func) => {
                    out.push_str(" c");
                    cur = *target;
                }
                TerminatorKind::SwitchInt { discr, targets } => {
                    let arms: Vec<BasicBlock> = targets.all_targets().to_vec();
                    let mut ends: Vec<BasicBlock> =
                        arms.iter().map(|b| resolve(self.elab, *b)).collect();
                    ends.dedup();
                    if ends.len() == 1 {
                        cur = ends[0];
                        continue;
                    }
                    let sets: Vec<HashSet<BasicBlock>> =
                        arms.iter().map(|b| self.reach(*b)).collect();
                    let common: Vec<BasicBlock> = sets[0]
                        .iter()
                        .copied()
                        .filter(|b| sets.iter().all(|s| s.contains(b)))
                        .collect();
                    // The join: the common block that no other common block reaches.
                    let join = common
                        .iter()
                        .copied()
                        .find(|j| common.iter().all(|o| o == j || !self.reach(*o).contains(j)));
                    let dp = discr
                        .place()
                        .ok_or("a switch on a constant in an elaborated drop")?;
                    if is_flag(self.elab, self.n_orig, &dp) {
                        let [(0, f)] = targets.iter().collect::<Vec<_>>()[..] else {
                            return Err("a switch on a drop flag that is not a test".into());
                        };
                        let _ = write!(out, " f {} {{", dp.local.as_u32());
                        self.walk(f, join, out, depth + 1)?;
                        out.push_str(" } {");
                        self.walk(targets.otherwise(), join, out, depth + 1)?;
                        out.push_str(" }");
                    } else if let Some(p) = dp.as_local().and_then(|l| self.discrs.get(&l)) {
                        let ty::Adt(adt, _) = p.ty(self.elab, self.tcx).ty.kind() else {
                            return Err("a variant test of a place that is not an enum".into());
                        };
                        let variant = |v: u128| {
                            adt.discriminants(self.tcx)
                                .find(|(_, d)| d.val == v)
                                .map(|(i, _)| i.as_u32())
                        };
                        let _ = write!(out, " v {} {}", canon(p), targets.iter().count() + 1);
                        for (v, b) in targets.iter() {
                            let i =
                                variant(v).ok_or("a variant test with an unknown discriminant")?;
                            let _ = write!(out, " {i} {{");
                            self.walk(b, join, out, depth + 1)?;
                            out.push_str(" }");
                        }
                        out.push_str(" * {");
                        self.walk(targets.otherwise(), join, out, depth + 1)?;
                        out.push_str(" }");
                    } else {
                        return Err(format!("an elaborated drop switches on {discr:?}"));
                    }
                    match join {
                        Some(j) => cur = j,
                        None => return Ok(()),
                    }
                }
                other => {
                    return Err(format!(
                        "an elaborated drop ends a block with {}",
                        other.name()
                    ));
                }
            }
        }
        Err("an elaborated drop with a cycle".into())
    }

    fn box_drop(&self, func: &Operand<'tcx>) -> bool {
        let Some((def, args)) = func.const_fn_def() else {
            return false;
        };
        let drop_trait = self.tcx.lang_items().drop_trait();
        self.tcx.trait_of_assoc(def) == drop_trait && args.type_at(0).is_box()
    }

    /// The tree of the drop, from its entry block.
    fn tree(&self) -> Result<String, String> {
        let mut preds: HashSet<BasicBlock> = HashSet::new();
        for &bb in &self.blocks {
            for s in self.elab.basic_blocks[bb].terminator().successors() {
                if self.blocks.contains(&s) {
                    preds.insert(s);
                }
            }
        }
        let mut out = String::new();
        // A drop that rustc removed has no block left.
        if let Some(&entry) = self.blocks.iter().filter(|b| !preds.contains(b)).min() {
            self.walk(entry, None, &mut out, 0)?;
        }
        Ok(out)
    }
}

/// The drops, flag tests and calls reached from start, by tag: one yield's drop path in elab, or
/// one state of the drop shim. A drop of the environment _1 counts once, as the shim expands it
/// into a drop of each capture.
fn shape(
    body: &Body<'_>,
    start: BasicBlock,
    env_drops: &HashSet<u32>,
    bad: &mut usize,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = vec![start];
    while let Some(bb) = stack.pop() {
        if !seen.insert(bb) {
            out.push("join".to_string());
            continue;
        }
        let t = body.basic_blocks[bb].terminator();
        let tag = t.source_info.scope.as_u32();
        match &t.kind {
            TerminatorKind::Drop { target, place, .. } => {
                if env_drops.contains(&tag) {
                    // The drop of what is left of the captures: one drop of the environment
                    // before the transform, a drop of each capture field after it.
                    let upvar_field = place.local == Local::from_u32(1)
                        && matches!(
                            place.projection.first(),
                            None | Some(ProjectionElem::Deref) | Some(ProjectionElem::Field(..))
                        )
                        && !place
                            .projection
                            .iter()
                            .any(|e| matches!(e, ProjectionElem::Downcast(..)));
                    if !upvar_field {
                        *bad += 1;
                    }
                } else {
                    out.push(format!("D{tag}"));
                }
                stack.push(*target);
            }
            TerminatorKind::Goto { target, .. } => stack.push(*target),
            TerminatorKind::SwitchInt { targets, .. } => {
                let mut ends: Vec<BasicBlock> = targets
                    .all_targets()
                    .iter()
                    .map(|b| resolve(body, *b))
                    .collect();
                ends.dedup();
                if ends.len() == 1 {
                    // A switch whose arms meet with no effect between: the cleanup passes fold
                    // it into a goto in one view and not in the other.
                    stack.push(ends[0]);
                    continue;
                }
                if !env_drops.contains(&tag) {
                    out.push(format!("S{tag}"));
                }
                let mut kids: Vec<BasicBlock> = targets.iter().map(|(_, b)| b).collect();
                kids.push(targets.otherwise());
                stack.extend(kids.into_iter().rev());
            }
            TerminatorKind::CoroutineDrop | TerminatorKind::Return => out.push("end".to_string()),
            TerminatorKind::Call { target, .. } => {
                out.push(format!("C{tag}"));
                stack.extend(*target);
            }
            other => out.push(other.name().to_string()),
        }
    }
    out
}

/// Every yield of elab against the case of its state in the real drop shim. The shim switches
/// on the state: 0 unresumed, 1 returned, 2 poisoned, 3 and up the suspension points, and the
/// case of a point is the drop path of its yield with the locals moved into the coroutine.
fn same_yields(elab: &Body<'_>, shim: &Body<'_>) -> bool {
    let mut env_drops = HashSet::new();
    for data in elab.basic_blocks.iter() {
        let t = data.terminator();
        if let TerminatorKind::Drop { place, .. } = &t.kind {
            if place.local == Local::from_u32(1) && place.projection.is_empty() {
                env_drops.insert(t.source_info.scope.as_u32());
            }
        }
    }
    let mut bad = 0usize;
    let mut yields: Vec<Vec<String>> = Vec::new();
    for data in elab.basic_blocks.iter() {
        if let TerminatorKind::Yield { drop: Some(d), .. } = &data.terminator().kind {
            yields.push(shape(elab, *d, &env_drops, &mut bad));
        }
    }
    let mut states: Vec<Vec<String>> = Vec::new();
    let mut bb = START_BLOCK;
    for _ in 0..shim.basic_blocks.len() {
        match &shim.basic_blocks[bb].terminator().kind {
            TerminatorKind::Goto { target, .. } => bb = *target,
            TerminatorKind::SwitchInt { targets, .. } => {
                for (v, b) in targets.iter() {
                    if v >= 3 {
                        states.push(shape(shim, b, &env_drops, &mut bad));
                    }
                }
                break;
            }
            _ => break,
        }
    }
    yields.sort();
    states.sort();
    yields == states && bad == 0
}

/// The drops and flag sets of an elaborated body, grouped by tag, for a comparison. Those of
/// cleanup blocks count as well: the unwind paths take their drops from them.
fn decisions(body: &Body<'_>, n_orig: usize) -> BTreeMap<u32, Vec<String>> {
    let mut by_tag: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for data in body.basic_blocks.iter() {
        for s in &data.statements {
            if let StatementKind::Assign(a) = &s.kind {
                let (p, rv) = &**a;
                if is_flag(body, n_orig, p) {
                    by_tag
                        .entry(s.source_info.scope.as_u32())
                        .or_default()
                        .push(format!("{p:?} = {rv:?}"));
                }
            }
        }
        let t = data.terminator();
        if let TerminatorKind::Drop { place, .. } = &t.kind {
            by_tag
                .entry(t.source_info.scope.as_u32())
                .or_default()
                .push(format!("drop({place:?})"));
        }
    }
    for lines in by_tag.values_mut() {
        lines.sort();
    }
    by_tag
}

/// The cleanup blocks from start to the resume of the unwind, in order. Built MIR drops each
/// place in scope there, one block per drop, and the drops pass decides which drops run.
///
/// ```text
///  bb4: _5 = boom() -> [return: bb5, unwind: bb9]
///  bb9 (cleanup): drop(_2) -> bb10      W 4 9,10,11
///  bb10 (cleanup): drop(_1) -> bb11
///  bb11 (cleanup): resume
/// ```
fn cleanup_chain(built: &Body<'_>, start: BasicBlock) -> Result<Vec<BasicBlock>, String> {
    let mut out = Vec::new();
    let mut cur = start;
    for _ in 0..=built.basic_blocks.len() {
        let data = &built.basic_blocks[cur];
        if !data.is_cleanup {
            return Err("an unwind edge leads to a block that is not a cleanup block".into());
        }
        out.push(cur);
        match &data.terminator().kind {
            TerminatorKind::Drop { target, .. } | TerminatorKind::Goto { target, .. } => {
                cur = *target
            }
            TerminatorKind::UnwindResume => return Ok(out),
            other => return Err(format!("a cleanup chain ends with {}", other.name())),
        }
    }
    Err("a cleanup chain with a cycle".into())
}

/// What the table needs of a built body, taken when rustc builds it, before any later query
/// can consume it.
struct Built {
    tags: Tags,
    blocks: usize,
    locals: usize,
    /// The place each built block that ends with a Drop drops.
    drops: BTreeMap<usize, String>,
    /// The same for the cleanup blocks, whose drops run while a panic unwinds.
    cleanup_drops: BTreeMap<usize, String>,
    /// The X, Y, R and A lines of the body.
    lines: String,
    /// Locals whose built type holds an opaque type.
    opaque: Vec<Local>,
    error: Option<String>,
}

type MirBuilt = for<'tcx> fn(TyCtxt<'tcx>, LocalDefId) -> &'tcx Steal<Body<'tcx>>;

static RUSTC_MIR_BUILT: OnceLock<MirBuilt> = OnceLock::new();
static BUILT: Mutex<BTreeMap<u32, Built>> = Mutex::new(BTreeMap::new());

/// Puts rustc's mir_built under a provider that tags each body as rustc builds it. The type
/// checking of one body can need the hidden type of an opaque type another body defines, and
/// computing that consumes the other body's mir_built: tagging at creation sees every body.
pub fn override_queries(_: &rustc_session::Session, providers: &mut rustc_middle::util::Providers) {
    let _ = RUSTC_MIR_BUILT.set(providers.queries.mir_built);
    providers.queries.mir_built = mir_built;
}

fn mir_built<'tcx>(tcx: TyCtxt<'tcx>, def: LocalDefId) -> &'tcx Steal<Body<'tcx>> {
    let steal = RUSTC_MIR_BUILT.get().expect("the provider is installed")(tcx, def);
    let built = {
        let mut body = steal.risky_hack_borrow_mut();
        let tags = tag(&mut body);
        built_of(tcx, &body, tags)
    };
    BUILT
        .lock()
        .expect("the table of built bodies")
        .insert(def.local_def_index.as_u32(), built);
    steal
}

fn built_of<'tcx>(tcx: TyCtxt<'tcx>, built: &Body<'tcx>, tags: Tags) -> Built {
    let mut out = Built {
        tags,
        blocks: built.basic_blocks.len(),
        locals: built.local_decls.len(),
        drops: BTreeMap::new(),
        cleanup_drops: BTreeMap::new(),
        lines: String::new(),
        opaque: Vec::new(),
        error: None,
    };
    for (bb, data) in built.basic_blocks.iter_enumerated() {
        if data.is_cleanup {
            if let TerminatorKind::Drop { place, .. } = &data.terminator().kind {
                out.cleanup_drops.insert(bb.as_usize(), canon(place));
            }
            // A cleanup block of a drop and replace moves the new value into the place whose
            // old value's drop panicked: the drops after it drop the new value. A value the table
            // cannot name is ?, and a chain that drops it is refused where it is used.
            for s in &data.statements {
                let (dst, src) = match &s.kind {
                    StatementKind::Assign(a) => match &a.1 {
                        Rvalue::Use(Operand::Move(src) | Operand::Copy(src), ..) => {
                            (canon(&a.0), canon(src))
                        }
                        _ => (canon(&a.0), "?".to_string()),
                    },
                    StatementKind::StorageLive(_)
                    | StatementKind::StorageDead(_)
                    | StatementKind::Nop
                    | StatementKind::FakeRead(_)
                    | StatementKind::PlaceMention(_)
                    | StatementKind::AscribeUserType(..)
                    | StatementKind::Coverage(_)
                    | StatementKind::ConstEvalCounter
                    | StatementKind::BackwardIncompatibleDropHint { .. } => continue,
                    _ => ("?".to_string(), "?".to_string()),
                };
                let _ = writeln!(out.lines, "M {} {dst} {src}", bb.as_usize());
            }
            continue;
        }
        // The unwind edge of a call, a drop or an assert: the chain of cleanup blocks it leads
        // to. Each drops a place in scope, and rustc's elaboration decides which drops run.
        let unwind = match &data.terminator().kind {
            TerminatorKind::Call { unwind, .. }
            | TerminatorKind::Drop { unwind, .. }
            | TerminatorKind::Assert { unwind, .. } => Some(*unwind),
            _ => None,
        };
        if let Some(UnwindAction::Cleanup(c)) = unwind {
            match cleanup_chain(built, c) {
                Ok(chain) => {
                    let chain: Vec<String> =
                        chain.iter().map(|b| b.as_usize().to_string()).collect();
                    let _ = writeln!(out.lines, "W {} {}", bb.as_usize(), chain.join(","));
                }
                Err(e) => out.error = Some(e),
            }
        }
        match &data.terminator().kind {
            TerminatorKind::Drop { place, .. } => {
                out.drops.insert(bb.as_usize(), canon(place));
            }
            // A call of core::mem::drop drops the value it moves in.
            TerminatorKind::Call { func, args, .. }
                if func
                    .const_fn_def()
                    .is_some_and(|(d, _)| tcx.is_diagnostic_item(rustc_span::sym::mem_drop, d)) =>
            {
                if let [arg] = &args[..] {
                    if let Operand::Move(p) = &arg.node {
                        let _ = writeln!(out.lines, "X {} {}", bb.as_usize(), canon(p));
                    }
                }
            }
            TerminatorKind::Yield { drop: Some(d), .. } => {
                let mut path = Vec::new();
                let mut cur = *d;
                for _ in 0..built.basic_blocks.len() {
                    match &built.basic_blocks[cur].terminator().kind {
                        TerminatorKind::Drop { target, .. }
                        | TerminatorKind::Goto { target, .. } => {
                            path.push(cur.as_usize().to_string());
                            cur = *target;
                        }
                        TerminatorKind::CoroutineDrop => {
                            path.push(cur.as_usize().to_string());
                            break;
                        }
                        other => {
                            out.error = Some(format!(
                                "the drop path of a yield ends with {}",
                                other.name()
                            ));
                            break;
                        }
                    }
                }
                let _ = writeln!(out.lines, "Y {} {}", bb.as_usize(), path.join(","));
            }
            _ => {}
        }
    }
    // Reference locals assigned once: to a borrow of a place (R), or to the value of another
    // reference (A).
    let mut assigns: BTreeMap<Local, Vec<&Rvalue<'_>>> = BTreeMap::new();
    for data in built.basic_blocks.iter().filter(|d| !d.is_cleanup) {
        for s in &data.statements {
            if let StatementKind::Assign(a) = &s.kind {
                if let Some(l) = a.0.as_local() {
                    assigns.entry(l).or_default().push(&a.1);
                }
            }
        }
    }
    // A call of a method of Pin that the poll rule reads as its pointer (poll.rs pin_alias)
    // gives the value of the pointer it takes or borrows: an A line as well.
    let mut pins: BTreeMap<Local, String> = BTreeMap::new();
    let mut called: BTreeMap<Local, usize> = BTreeMap::new();
    for data in built.basic_blocks.iter().filter(|d| !d.is_cleanup) {
        if let TerminatorKind::Call { destination, .. } = &data.terminator().kind {
            if let Some(l) = destination.as_local() {
                *called.entry(l).or_default() += 1;
            }
        }
    }
    for data in built.basic_blocks.iter().filter(|d| !d.is_cleanup) {
        let TerminatorKind::Call {
            func,
            args,
            destination,
            ..
        } = &data.terminator().kind
        else {
            continue;
        };
        let (Some((def, gargs)), Some(dest), [arg]) =
            (func.const_fn_def(), destination.as_local(), &args[..])
        else {
            continue;
        };
        if called.get(&dest) != Some(&1) || assigns.contains_key(&dest) {
            continue;
        }
        let Some(by_borrow) = crate::poll::pin_alias(tcx, def, gargs) else {
            continue;
        };
        let Some(p) = arg.node.place() else { continue };
        let value = if by_borrow {
            match p
                .as_local()
                .and_then(|a| assigns.get(&a))
                .map(|rvs| &rvs[..])
            {
                Some([Rvalue::Ref(_, _, q)]) => canon(q),
                _ => continue,
            }
        } else {
            canon(&p)
        };
        pins.insert(dest, value);
    }
    for (l, rvs) in assigns {
        match rvs[..] {
            [Rvalue::Ref(_, _, p)] => {
                let _ = writeln!(out.lines, "R {} {}", l.as_u32(), canon(p));
            }
            [Rvalue::Use(Operand::Copy(p) | Operand::Move(p), ..)]
                if built.local_decls[l].ty.is_ref() =>
            {
                let _ = writeln!(out.lines, "A {} {}", l.as_u32(), canon(p));
            }
            _ => {}
        }
    }
    for (l, value) in pins {
        let _ = writeln!(out.lines, "A {} {value}", l.as_u32());
    }
    out.opaque = built
        .local_decls
        .iter_enumerated()
        .filter(|(_, d)| d.ty.has_opaque_types())
        .map(|(l, _)| l)
        .collect();
    out
}

/// Writes DIR/<krate>.drops for every function, closure, coroutine and constant body of the
/// crate, inline const blocks included. The driver installs override_queries for this session.
pub fn write(tcx: TyCtxt<'_>, krate: &str, dir: &str) -> Result<(), String> {
    let keys: Vec<LocalDefId> = tcx
        .mir_keys(())
        .iter()
        .copied()
        .filter(|d| {
            matches!(
                tcx.def_kind(*d),
                DefKind::Fn
                    | DefKind::AssocFn
                    | DefKind::Closure
                    | DefKind::Const
                    | DefKind::AssocConst
                    | DefKind::Static { .. }
            ) || crate::names::is_inline_const(tcx, d.to_def_id())
        })
        .filter(|d| tcx.hir_maybe_body_owned_by(*d).is_some())
        .collect();
    // 1. Build every body. The provider tags it and keeps what the table needs of it.
    for &def in &keys {
        let _ = tcx.mir_built(def);
    }
    // 2. Elaborate a clone of mir_promoted with the coroutine transform switched off: it returns
    // at once for a body whose yield type is not set. A trivial constant has no promoted MIR
    // and no drop.
    let mut elabs = Vec::new();
    for &def in &keys {
        let (p, _) = if tcx.is_trivial_const(def) {
            (None, None)
        } else {
            let (p, q) = tcx.mir_promoted(def);
            (Some(p), Some(q))
        };
        match p {
            Some(p) if !p.is_stolen() => {
                let mut b = p.borrow().clone();
                if let Some(c) = b.coroutine.as_mut() {
                    c.yield_ty = None;
                }
                rustc_mir_transform::run_analysis_to_runtime_passes(tcx, &mut b);
                elabs.push(Some(b));
            }
            _ => elabs.push(None),
        }
    }
    let mut table = String::new();
    let mut built_all = std::mem::take(&mut *BUILT.lock().expect("the table of built bodies"));
    for (&def, elab) in keys.iter().zip(&elabs) {
        let name = tcx.def_path_str(def);
        let built = built_all
            .remove(&def.local_def_index.as_u32())
            .ok_or_else(|| {
                format!("drops table: {name} was built before the provider was installed")
            })?;
        if let Some(e) = &built.error {
            return Err(format!("drops table: {name}: {e}"));
        }
        let n_orig = built.locals;
        // 3. The self-check against the real query. A body whose promoted MIR constant
        // evaluation consumed is read from the real query itself. One whose real MIR it
        // consumed too has no elaboration: its line U says so, and any drop the drops pass
        // keeps in it then has no drop of rustc to match.
        let real =
            (!tcx.is_trivial_const(def)).then(|| tcx.mir_drops_elaborated_and_const_checked(def));
        let real_body = real.filter(|r| !r.is_stolen()).map(|r| r.borrow().clone());
        let elab: Option<Body<'_>> = match (elab, &real_body) {
            (Some(e), Some(r)) => {
                let same = match r.coroutine_drop() {
                    Some(shim) => same_yields(e, shim),
                    None => decisions(e, n_orig) == decisions(r, n_orig),
                };
                if !same {
                    return Err(format!(
                        "drops table: the elaborated drops of {name} differ from rustc's own query"
                    ));
                }
                Some(e.clone())
            }
            (None, Some(r)) if r.coroutine_drop().is_none() => Some(r.clone()),
            (Some(e), None) => Some(e.clone()),
            _ => None,
        };
        let _ = writeln!(table, "B {name}");
        if real_body.is_none() && !tcx.is_trivial_const(def) {
            table.push_str("U\n");
        }
        let _ = writeln!(table, "N {} {}", built.blocks, n_orig);
        table.push_str(&built.lines);
        let Some(elab) = elab else { continue };
        // 4. Flag sets and drops. A set tagged with its drop and held in a block of that drop
        // is in the drop's tree. One tagged with its drop and held elsewhere runs right after
        // the drop. One tagged with another terminator runs on the side of it where rustc put
        // it. In the block that this terminator ends, it runs before the terminator: there
        // rustc clears the flag of each place that a call moves, so the unwind edge of the call
        // does not drop that place again. In a block that rustc adds on the return edge of a
        // call, whose Goto carries the call's tag, it runs after the call: after the bar.
        //
        //   elaborated MIR (_9 flags _3, _8 flags _2)        table (built bb5: 2 statements)
        //   bb5: s0; s1; _9 = false; _2 = g(move _3) -> bb9  S 5 2:9=0 | 8=1
        //   bb9: _8 = true; goto -> bb6  (on the return edge)
        let tags = &built.tags;
        let loc_of = |scope: SourceScope| -> Result<Loc, String> {
            tags.get(&scope.as_u32()).copied().ok_or_else(|| {
                format!("drops table: {name}: an elaborated statement without a built location")
            })
        };
        // The same holds in the cleanup blocks: a set there is tagged with a cleanup drop or with
        // a statement of the cleanup block (the move of a drop and replace).
        let is_drop_term = |l: &Loc| {
            l.term && (built.drops.contains_key(&l.bb) || built.cleanup_drops.contains_key(&l.bb))
        };
        let mut sets: BTreeMap<(usize, usize), Vec<String>> = BTreeMap::new();
        let mut after: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        for data in elab.basic_blocks.iter() {
            for s in &data.statements {
                let StatementKind::Assign(a) = &s.kind else {
                    continue;
                };
                let (dst, rv) = &**a;
                if !is_flag(&elab, n_orig, dst) {
                    continue;
                }
                let v = const_bool(rv).ok_or_else(|| {
                    format!(
                        "drops table: {name}: a drop flag set to a value that is not a constant"
                    )
                })?;
                let l = loc_of(s.source_info.scope)?;
                let set = format!("{}={}", dst.local.as_u32(), v as u8);
                if is_drop_term(&l) {
                    if data.terminator().source_info.scope != s.source_info.scope {
                        after.entry(l.bb).or_default().push(set);
                    }
                } else if l.term
                    && data.terminator().source_info.scope == s.source_info.scope
                    && !matches!(data.terminator().kind, TerminatorKind::Goto { .. })
                {
                    sets.entry((l.bb, l.idx))
                        .or_default()
                        .push(format!("{}:{set}", l.idx));
                } else if l.term {
                    sets.entry((l.bb, usize::MAX)).or_default().push(set);
                } else {
                    sets.entry((l.bb, l.idx))
                        .or_default()
                        .push(format!("{}:{set}", l.idx));
                }
            }
        }
        let mut by_block: BTreeMap<usize, (Vec<String>, Vec<String>)> = BTreeMap::new();
        for ((bb, idx), v) in sets {
            let e = by_block.entry(bb).or_default();
            if idx == usize::MAX {
                e.1.extend(v)
            } else {
                e.0.extend(v)
            }
        }
        for (bb, (before, at_term)) in by_block {
            let _ = writeln!(table, "S {bb} {} | {}", before.join(" "), at_term.join(" "));
        }
        // The tag of each built Drop terminator, from the tags map.
        let mut drop_tags: BTreeMap<usize, u32> = BTreeMap::new();
        for (t, l) in tags.iter() {
            if l.term && built.drops.contains_key(&l.bb) {
                drop_tags.insert(l.bb, *t);
            }
        }
        for (bb, place) in &built.drops {
            let tg = drop_tags[bb];
            let mut tree = Dag::new(tcx, &elab, n_orig, tg, false)
                .tree()
                .map_err(|e| format!("drops table: {name} bb{bb}: {e}"))?;
            for set in after.remove(bb).unwrap_or_default() {
                let (f, v) = set.split_once('=').expect("flag=value");
                let _ = write!(tree, " s {f} {v}");
            }
            let _ = writeln!(table, "D {bb} {place}{tree}");
        }
        // The drops of the cleanup blocks, elaborated in their own blocks.
        let cleanup_tags: BTreeMap<usize, u32> = tags
            .iter()
            .filter(|(_, l)| l.term && built.cleanup_drops.contains_key(&l.bb))
            .map(|(t, l)| (l.bb, *t))
            .collect();
        for (bb, place) in &built.cleanup_drops {
            let tg = cleanup_tags[bb];
            let mut tree = Dag::new(tcx, &elab, n_orig, tg, true)
                .tree()
                .map_err(|e| format!("drops table: {name} cleanup bb{bb}: {e}"))?;
            for set in after.remove(bb).unwrap_or_default() {
                let (f, v) = set.split_once('=').expect("flag=value");
                let _ = write!(tree, " s {f} {v}");
            }
            let _ = writeln!(table, "C {bb} {place}{tree}");
        }
        // Locals whose built type holds an opaque type that, revealed, has no drop glue: Rust
        // drops nothing there.
        let post = ty::TypingEnv::post_analysis(tcx, def);
        for l in &built.opaque {
            if !elab.local_decls[*l].ty.needs_drop(tcx, post) {
                let _ = writeln!(table, "Q {}", l.as_u32());
            }
        }
    }
    let path = format!("{dir}/{krate}.drops");
    std::fs::write(&path, table).map_err(|e| format!("write {path}: {e}"))?;
    // The coercions to fn pointer types of every body, which the extraction session reads
    // (fnptr.rs write_table).
    crate::fnptr::write_table(tcx, krate, dir)
}
