//! The extractor IR: MIR with calls, asserts and drops as statements and no cleanup paths.

use rustc_hir::def_id::DefId;
use rustc_middle::{
    mir::{BinOp, Local, Operand, Place, Rvalue},
    ty::{GenericArgs, Ty},
};
use rustc_span::Span;

/// A located extraction failure.
pub type Res<T> = Result<T, String>;

pub struct LocalInfo<'tcx> {
    pub ty: Ty<'tcx>,
    /// Source name when the local is a user variable.
    pub name: Option<String>,
    /// Lean type that replaces the translation of ty (materialized references).
    pub lean_ty: Option<String>,
}

pub struct Body<'tcx> {
    pub def_id: DefId,
    pub span: Span,
    pub locals: Vec<LocalInfo<'tcx>>,
    /// Locals 1..=arg_count are the parameters. Local 0 is the return place.
    pub arg_count: usize,
    /// Capture parameters of a closure or coroutine body, in upvar order. They stand for
    /// the fields of the environment local, which is then never used.
    pub caps: Vec<Local>,
    /// The environment local of a closure or coroutine body.
    pub env: Option<Local>,
    /// The resume argument local of a coroutine body.
    pub resume: Option<Local>,
    pub blocks: Vec<Block<'tcx>>,
    /// Set when the result holds a mutable reference into a parameter (DESIGN.md 4.4).
    pub ret_lend: Option<RetLend>,
    /// Locals that hold references made from raw pointers, with the type the pointer points
    /// to (raw.rs). Each reference at the top of their type is a Commonware.Raw.Ref.
    pub raw_roots: std::collections::BTreeMap<Local, Ty<'tcx>>,
    /// Vector parameters whose capacity the caller passes (raw_cap.rs), each with the local
    /// that holds it. Those locals are extra parameters after all the others, in this order.
    pub kept_caps: Vec<(Local, Local)>,
    /// The callable parameter of a variant that takes a callable which keeps a mutable
    /// borrow (fnstate.rs). Its Lean value is a Commonware.Std.FnSt, each call through it
    /// changes its state, and it is returned after the result like a &mut parameter.
    pub lend_param: Option<Local>,
    /// The locals that hold a callable whose Lean value takes the drops of its caller's unwind
    /// edge as lent over its &mut arguments (fnstate.rs arg_lent): a parameter of a lent giver,
    /// the temporaries and references that carry it to its calls, and a closure that the body
    /// hands to such a parameter. A call through one passes lent as its last argument.
    pub arg_lent: std::collections::BTreeSet<Local>,
    /// Set for every coroutine body: the captures a drop of the unpolled future runs, in upvar
    /// order (drops_gen.rs). The body then starts with the scope of its first poll, so such a
    /// drop never enters it.
    pub entry_drops: Option<Vec<Place<'tcx>>>,
    /// Set when the body takes the parameter lent (drops_gen.rs lent_param).
    pub lent: Option<LentParam>,
    /// The awaits whose future gets the drops of this body as its lent, by the local that
    /// receives the future where it is made (drops_gen.rs plan).
    pub lent_sites: std::collections::BTreeMap<Local, LentSite<'tcx>>,
    /// The slice captures that a cursor local took over (borrows.rs find_taken), each with
    /// the cursor and the local of the function from the cursor's window to the whole slice.
    /// While the cursor is re-pointed, the capture's value is that function of the window.
    pub cursor_of: std::collections::BTreeMap<Local, (Local, Local)>,
    /// Blocks that a pass split off another block (erase.rs split), each with that block. A
    /// tail keeps the statements and the terminator of the block it came from, whatever later
    /// rewiring does to its predecessors (drops_gen.rs ends).
    pub split_from: std::collections::BTreeMap<usize, usize>,
    /// The locals that hold the end of a borrow of UninitSlice::new (views.rs). The statement
    /// that runs such an end may follow the drop of the last value that held the region, in
    /// the block that drop ends (drops_gen.rs sets_and_drops).
    pub view_ends: std::collections::BTreeSet<Local>,
    /// The borrows of UninitSlice::new of the body (views.rs), in the order of the calls.
    pub views: Vec<ViewRec>,
    /// The tuples of branch futures of the select! expansions (select.rs), each with its output
    /// enum. The await of such a tuple is the biased select over its fields (Core
    /// Future.selectAll), which owns the tuple: the frame drops it nowhere (drops_gen.rs).
    pub selects: std::collections::BTreeMap<Local, DefId>,
    /// The references that a call returned into an argument, whose Lean variable holds the
    /// referent (borrows.rs), each with the place it borrows and the local of its write-back.
    /// None when two statements of the body see different ones. A cleanup block that refills
    /// a place behind such a reference reaches the borrowed value through the write-back
    /// (drops_gen.rs refill_target).
    pub ref_lents: std::collections::BTreeMap<Local, Option<(Place<'tcx>, Local)>>,
}

/// One borrow of UninitSlice::new: the slice it borrows, the region it gives and the end of
/// the borrow, which reads the bytes back into the slice and frees the region (views.rs).
pub struct ViewRec {
    /// The &mut [u8] parameter or capture whose referent the end writes back.
    pub cap: Local,
    /// The local that receives the region.
    pub region: Local,
    /// The local of the end of the borrow, an M (Array U8).
    pub end: Local,
    /// The locals that may hold the region.
    pub holders: std::collections::BTreeSet<Local>,
}

/// The parameter lent of a body that borrows values by &mut: what the body that lends them
/// owes when the whole future is dropped while this one waits, or when a panic unwinds out of
/// this body, one function of the borrowed values per destructor (Core/DropList.lean). Its
/// default runs nothing.
///
/// ```text
///  async fn k(x: &mut X)      k.closure_0 (x : X) (lent : List (X -> M Unit) := [])
///  at each await of k         M.withDrops ([what k owes there] ++ lent.map fun e => e x)
///                               (Future.await a)
///  fn s(x: &mut X)            s (x : X) (lent : List (X -> M Unit) := [])
///  at each unwind edge of s   M.unwinding ([what s drops there] ++ lent.map fun e => e x) ..
/// ```
pub struct LentParam {
    /// The Lean type of lent.
    pub ty: String,
    /// The values lent takes: the borrowed captures of a coroutine body in upvar order, or the
    /// &mut parameters of a function in order (drops_gen.rs takes_sync_lent). Empty for a
    /// function that returns such a coroutine and passes its own lent on.
    pub caps: Vec<Local>,
}

/// A site that hands the drops of this body to the callee as its lent: an await whose future
/// takes them, or a call of a function that takes them (drops_gen.rs takes_sync_lent). One
/// function per entry of drops, then the entries of the lent of this body, if it has one. Each
/// function writes the values it gets back as the await or the call does (replay). fut is the
/// awaited local, none for a call (emit_body.rs lent_list_fn).
pub struct LentSite<'tcx> {
    pub fut: Option<Local>,
    pub outs: Vec<Local>,
    pub drops: Vec<(Option<Local>, Place<'tcx>)>,
    /// The statements after the await that write back what the future borrowed (borrows.rs).
    /// A cleanup replays the ones it reads on the values it gets: needs lists them for each
    /// entry of drops, cap_needs for the lent of this body.
    pub replay: Vec<Stmt<'tcx>>,
    pub needs: Vec<Vec<usize>>,
    pub cap_needs: Vec<usize>,
}

/// How a body that returns a mutable reference hands back the write-back function.
///
/// ```text
///  Rust   fn get_mut(&mut self, k: &K) -> Option<&mut V>
///  Lean   get_mut self k : M (Option V × (V → M Self))
/// ```
pub struct RetLend {
    /// Holds the write-back of the current result: new referent, then the final value of
    /// the parameter, to the new value of the parameter.
    pub wb: Local,
    /// The parameter the result borrows.
    pub param: Local,
    /// The Lean type of the function that is returned after the result.
    pub fn_ty: String,
}

pub struct Block<'tcx> {
    pub stmts: Vec<Stmt<'tcx>>,
    pub term: Term<'tcx>,
    pub term_span: Span,
}

#[derive(Clone)]
pub struct Stmt<'tcx> {
    pub kind: StmtKind<'tcx>,
    pub span: Span,
}

#[derive(Clone)]
pub enum Callee<'tcx> {
    /// A function item with its generic arguments.
    Fn(DefId, GenericArgs<'tcx>),
    /// A closure or function value held in an operand.
    Value(Operand<'tcx>),
}

#[derive(Clone)]
pub enum Rv<'tcx> {
    Mir(Rvalue<'tcx>),
    Use(Operand<'tcx>),
    /// Checked arithmetic that panics on overflow. Replaces a WithOverflow op and its Assert.
    Checked(BinOp, Operand<'tcx>, Operand<'tcx>),
    /// A pure Lean function applied to operands.
    Model(&'static str, Vec<Operand<'tcx>>),
    /// The write-back of a result that holds a mutable reference: a function from a new
    /// referent and the value of the borrowed parameter to the new value of that parameter.
    /// The first part is the write-back of the reference itself, when a model lent it. The
    /// second is the place inside the parameter that the referent goes to. None for a
    /// result that holds no reference, such as None.
    RetWb(Option<Operand<'tcx>>, Option<Place<'tcx>>),
    /// A write-back function held in a local, applied to the new value of the referent.
    /// The result is the new value of the borrowed place, in M.
    Apply(Operand<'tcx>, Operand<'tcx>),
    /// The value of a borrowed collection recovered from a handle that kept the borrow:
    /// Commonware.Std.Lends.lends, in M.
    Finish(Operand<'tcx>),
    /// The write-back of a part of the referent of a lent reference: a function from a new
    /// value of the part (*w).p to the new borrowed place. It puts the part into the current
    /// referent of w and applies the write-back of w.
    WbPart(Operand<'tcx>, Place<'tcx>),
    /// The destructor of a value whose drop can run code the model does not know:
    /// core.mem.drop_glue, an uninterpreted effect in M.
    DropGlue(Operand<'tcx>),
    /// The same destructor, run only when the flag is true: core.mem.drop_glue_if.
    DropGlueIf(Operand<'tcx>, Operand<'tcx>),
    /// A row of raw memory (raw_rows.rs): a Lean template in M over the operands. {i} is
    /// operand i, {in} its value as a Nat.
    Row(String, Vec<Operand<'tcx>>),
    /// A reference to a part of the value behind a reference made from a raw pointer: the
    /// place, and the index of the Deref of that reference in its projection. Reads nothing.
    RefProj(Place<'tcx>, usize),
}

#[derive(Clone)]
pub enum StmtKind<'tcx> {
    Assign(Place<'tcx>, Rv<'tcx>),
    /// outs receive the new values of the mutable reference arguments, in argument order.
    /// mut_generic is set when a &mut argument enters through a type parameter of the callee.
    /// lend is set when a handle that keeps a mutable borrow is passed by value and the
    /// result does not keep the borrow. The model then returns the final handle as well.
    /// extra lists the arguments whose new value comes back although their declared type is
    /// not a mutable reference (both cases above).
    Call {
        dest: Place<'tcx>,
        func: Callee<'tcx>,
        args: Vec<Operand<'tcx>>,
        outs: Vec<Local>,
        mut_generic: bool,
        lend: bool,
        extra: Vec<usize>,
        /// The result holds a reference that borrows through a handle passed by value, so
        /// the callee signature does not name the borrowed collection.
        handle_wb: bool,
        /// The argument that extra names is a callable without state, which goes to a root
        /// whose callable has state (captures.rs lend_param_of). Its Lean value is wrapped as
        /// an FnSt over the state () (Std/FnState.lean ofFn1), which the root gives back.
        of_fn: bool,
    },
    Assert {
        cond: Operand<'tcx>,
        expected: bool,
    },
    /// dest = Future.await fut. outs receive the new values of the places the future
    /// borrowed mutably. path lists the places that the drop path of the Yield drops, in
    /// MIR order: what Rust drops when the future is dropped while it waits there. drops are
    /// the leaves of rustc's elaborated drops of that path (drops_gen.rs), each with the guard
    /// that the tests on its way leave open at the await.
    /// views lists the borrows of UninitSlice::new whose region is live where the future
    /// waits, as (slice, region, end) of their ViewRec (views.rs at_awaits): a drop of the
    /// future there hands the lender the bytes of each region, then ends each borrow.
    Await {
        dest: Place<'tcx>,
        fut: Place<'tcx>,
        outs: Vec<Local>,
        path: Vec<Place<'tcx>>,
        drops: Vec<(Option<Local>, Place<'tcx>)>,
        views: Vec<(Local, Local, Local)>,
    },
    Drop(Place<'tcx>),
    /// Kept until the borrows pass, which uses it to end mappings.
    StorageDead(Local),
    /// What runs when the next statement panics, before the panic leaves the body: the leaves
    /// of rustc's elaborated cleanup chain of its unwind edge, in order, each with the guard
    /// that the tests on its way leave open (drops_gen.rs unwinds). The next statement is a
    /// call, an await, an assert, a checked operation or a drop, or the block ends in a panic.
    /// The second list pairs a value of lent (LentParam caps) with the local that holds it as
    /// the chain leaves it, when a cleanup block of the chain moved a value into a part of it.
    Unwind(Vec<(Option<Local>, Place<'tcx>)>, Vec<(Local, Local)>),
}

#[derive(Clone)]
pub enum Term<'tcx> {
    Goto(usize),
    /// Integer or bool switch. The last target is the otherwise arm.
    Switch {
        discr: Operand<'tcx>,
        values: Vec<u128>,
        targets: Vec<usize>,
    },
    /// Switch on the variant of an enum place. arms pair a variant index with a target.
    Match {
        place: Place<'tcx>,
        arms: Vec<(u32, usize)>,
        otherwise: Option<usize>,
    },
    Return,
    Unreachable,
    Panic,
    /// path lists the places that the drop target of the MIR Yield drops, in order, up to
    /// its CoroutineDrop (lower.rs drop_path).
    Yield {
        value: Operand<'tcx>,
        resume: usize,
        resume_arg: Place<'tcx>,
        path: Vec<Place<'tcx>>,
    },
    /// A terminator of the cancellation or unwind paths. Those paths are not followed, so
    /// such a block is unreachable in the IR. Reaching one is an error at emission.
    Unsupported(&'static str),
}

impl<'tcx> Term<'tcx> {
    pub fn successors(&self) -> Vec<usize> {
        match self {
            Term::Goto(t) => vec![*t],
            Term::Switch { targets, .. } => targets.clone(),
            Term::Match {
                arms, otherwise, ..
            } => arms
                .iter()
                .map(|a| a.1)
                .chain(otherwise.iter().copied())
                .collect(),
            Term::Yield { resume, .. } => vec![*resume],
            Term::Return | Term::Unreachable | Term::Panic | Term::Unsupported(_) => vec![],
        }
    }

    pub fn successors_mut(&mut self) -> Vec<&mut usize> {
        match self {
            Term::Goto(t) => vec![t],
            Term::Switch { targets, .. } => targets.iter_mut().collect(),
            Term::Match {
                arms, otherwise, ..
            } => arms
                .iter_mut()
                .map(|a| &mut a.1)
                .chain(otherwise.iter_mut())
                .collect(),
            Term::Yield { resume, .. } => vec![resume],
            Term::Return | Term::Unreachable | Term::Panic | Term::Unsupported(_) => vec![],
        }
    }
}

impl<'tcx> Body<'tcx> {
    /// The type of a place, with the variant when it ends in a downcast.
    pub fn place_ty(
        &self,
        tcx: rustc_middle::ty::TyCtxt<'tcx>,
        place: Place<'tcx>,
    ) -> rustc_middle::mir::PlaceTy<'tcx> {
        let mut pty = rustc_middle::mir::PlaceTy::from_ty(self.locals[place.local.as_usize()].ty);
        for elem in place.projection.iter() {
            pty = pty.projection_ty(tcx, elem);
        }
        pty
    }

    /// Adds a local and returns its index.
    pub fn fresh(&mut self, ty: Ty<'tcx>) -> Local {
        self.locals.push(LocalInfo {
            ty,
            name: None,
            lean_ty: None,
        });
        Local::from_usize(self.locals.len() - 1)
    }
}

impl<'tcx> Body<'tcx> {
    pub fn operand_ty(&self, tcx: rustc_middle::ty::TyCtxt<'tcx>, op: &Operand<'tcx>) -> Ty<'tcx> {
        match op {
            Operand::Copy(p) | Operand::Move(p) => self.place_ty(tcx, *p).ty,
            Operand::Constant(c) => c.const_.ty(),
            Operand::RuntimeChecks(_) => tcx.types.bool,
        }
    }
}
