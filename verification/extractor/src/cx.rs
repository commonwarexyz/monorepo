//! Shared extraction state: configuration, work queues and the externals list.

use crate::{
    config::{CrateConfig, any_glob},
    ir::Res,
    names,
};
use rustc_hir::def_id::DefId;
use rustc_middle::ty::{self, TyCtxt};
use rustc_span::Span;
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashSet},
};

/// How an item is treated.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    /// Translated from its MIR or its definition.
    Extract,
    /// Referenced by name. A hand model must exist.
    External,
    /// Observability. Removed from the output.
    Erased,
}

/// The bounds in scope of the item being translated (Cx::enter), and the item whose generics
/// declare its type parameters: the typeck root of a closure or async block is its function.
#[derive(Clone, Default)]
pub struct Env<'tcx> {
    pub clauses: Vec<ty::Clause<'tcx>>,
    pub root: Option<DefId>,
}

impl<'tcx> std::ops::Deref for Env<'tcx> {
    type Target = Vec<ty::Clause<'tcx>>;
    fn deref(&self) -> &Self::Target {
        &self.clauses
    }
}

pub struct Cx<'a, 'tcx> {
    pub tcx: TyCtxt<'tcx>,
    pub cfg: &'a CrateConfig,
    /// Functions, closures and constants waiting for extraction.
    pub fn_queue: RefCell<Vec<DefId>>,
    pub fn_seen: RefCell<HashSet<DefId>>,
    /// Local data types waiting for extraction.
    pub adt_queue: RefCell<Vec<DefId>>,
    pub adt_seen: RefCell<HashSet<DefId>>,
    /// Lean name to Rust description of every referenced item that is not extracted.
    pub externals: RefCell<BTreeMap<String, String>>,
    /// Lean name to def path, used to reject two items that map to one name.
    pub lean_names: RefCell<BTreeMap<String, DefId>>,
    /// Trait obligations of the associated types translated since the last drain.
    pub proj_reqs: RefCell<Vec<rustc_middle::ty::TraitRef<'tcx>>>,
    /// Local trait impls to emit as instances, in discovery order.
    pub impls: RefCell<Vec<DefId>>,
    /// Trait references already resolved, with the local impls each one needs.
    pub impl_memo: RefCell<
        std::collections::HashMap<(ty::TraitRef<'tcx>, ty::TypingEnv<'tcx>), Resolved<'tcx>>,
    >,
    /// Finished definitions, in an order where each follows the definitions it names.
    pub outs: RefCell<Vec<crate::emit_fn::FnOut<'tcx>>>,
    /// The instance binders of every finished definition.
    pub fn_reqs: RefCell<std::collections::HashMap<DefId, Vec<ty::TraitRef<'tcx>>>>,
    /// The binders among them that the definition takes as the class Pinned of their bound
    /// (emit_fn.rs pinned).
    pub fn_pins: RefCell<std::collections::HashMap<DefId, Vec<ty::TraitRef<'tcx>>>>,
    /// The types whose sizes every finished definition takes as binders, over its own generic
    /// parameters (exact.rs size_need).
    pub fn_sizes: RefCell<std::collections::HashMap<DefId, Vec<ty::Ty<'tcx>>>>,
    /// The types whose sizes the definition being emitted takes as binders so far.
    pub size_needs: RefCell<Vec<ty::Ty<'tcx>>>,
    /// The destructors of associated types that instances declare, each with its impl and the
    /// Drop impls of this crate that its value reaches. assemble.rs functions writes each one
    /// after the instances and wired destructors of those Drop impls (instance_in).
    pub late_destructs: RefCell<Vec<(DefId, Vec<DefId>, String)>>,
    /// The type parameters whose Cell instances every finished definition takes as binders
    /// (cells.rs keep).
    pub fn_cells: RefCell<std::collections::HashMap<DefId, Vec<ty::Ty<'tcx>>>>,
    /// The types whose Cell instances the definition or destructor being emitted needs so far,
    /// each with where and why (cells.rs need).
    pub cell_needs: RefCell<Vec<crate::cells::Need<'tcx>>>,
    /// Definitions started. None while one is still being emitted, else its index in outs.
    pub progress: RefCell<std::collections::HashMap<DefId, Option<usize>>>,
    /// The built MIR of each body whose extraction failed. rustc's analysis may steal
    /// mir_built after the first attempt, and a later attempt reports the same error from this
    /// copy (extract.rs process_in, drops_gen.rs kept_built).
    pub failed_mir: RefCell<std::collections::HashMap<DefId, rustc_middle::mir::Body<'tcx>>>,
    /// Set while translating the type of a value that carries a mutable reference, such as
    /// Option<&mut T>. The reference then translates to its referent (DESIGN.md 4.4).
    pub carrier: std::cell::Cell<bool>,
    /// Errors of bodies that failed, collected in survey mode.
    pub failures: RefCell<Vec<String>>,
    /// External items by kind, for the generated declarations (stubs.rs).
    /// Functions: Lean name to the item and the argument positions returned by convention.
    /// The flag marks a write-back through a handle argument.
    pub ext_fns: RefCell<BTreeMap<String, (DefId, Vec<usize>, bool)>>,
    /// The first use of each external item, by Lean name: where a refusal of an item without a
    /// model points (stubgen.rs no_model).
    pub ext_use_spans: RefCell<std::collections::HashMap<String, Span>>,
    /// The impls of other crates whose instance leaves a method uninterpreted: a use of one is
    /// refused (overlap.rs resolve).
    pub unmodelled_impls: RefCell<HashSet<DefId>>,
    pub ext_adts: RefCell<Vec<DefId>>,
    /// Lean names of the trait object types that the output names. Each is an opaque type.
    pub ext_dyns: RefCell<std::collections::BTreeSet<String>>,
    /// Lean types of the trait objects whose builtin impl Debug generated code names
    /// (builtin.rs). Each gets an uninterpreted instance with its type (stubgen.rs).
    pub dyn_debugs: RefCell<std::collections::BTreeSet<String>>,
    /// The hidden result types of trait methods declared with impl Future that were checked,
    /// with the reason one of their impls owes something (drops_gen.rs rpitit_owes_nothing).
    pub rpitit_memo: RefCell<std::collections::HashMap<DefId, Option<String>>>,
    /// External constants of data types. Their declaration is a computation in M.
    pub ext_consts: RefCell<Vec<DefId>>,
    /// External data types whose constructors or fields extracted code uses.
    pub open_adts: RefCell<HashSet<DefId>>,
    pub ext_traits: RefCell<Vec<DefId>>,
    /// Where rules of the borrows pass fired: rule, function, location. Written by a
    /// survey run for the audit of a rule change.
    pub borrow_log: RefCell<Vec<String>>,
    /// Types already checked for cells: the cell-owning type found inside, if any.
    pub cell_memo: RefCell<std::collections::HashMap<ty::Ty<'tcx>, Option<String>>>,
    /// The Cell instances this crate writes for its data types, by Lean name, each with the
    /// generic indices of the type parameters it asks a Cell instance of (cells.rs).
    pub cell_params: RefCell<Vec<(String, Vec<u32>)>>,
    /// Functions that return a reference made from a raw pointer, with the type it points to.
    pub raw_returns: RefCell<std::collections::HashMap<DefId, ty::Ty<'tcx>>>,
    /// Functions that take the capacity of vector parameters from their callers, with the
    /// index of each such parameter's local, in the order of the extra arguments (raw_cap.rs).
    pub kept_caps: RefCell<std::collections::HashMap<DefId, Vec<usize>>>,
    /// The companions as_ref_at of the as_ref methods that Bytes::from_owner needs, by the
    /// as_ref method (raw_bytes.rs). Each is written right after its as_ref.
    pub companions: RefCell<std::collections::HashMap<DefId, crate::emit_fn::FnOut<'tcx>>>,
    /// The variants 'lend of local functions that take a callable which keeps a mutable
    /// borrow (fnstate.rs), by function, with the index of that parameter. Each is written
    /// right after its function.
    pub lend_variants:
        RefCell<std::collections::HashMap<DefId, (usize, crate::emit_fn::FnOut<'tcx>)>>,
    /// Set while the next body to run through the passes is such a variant: the index of
    /// its callable parameter.
    pub variant_lend: std::cell::Cell<Option<usize>>,
    /// While the default body of a provided method that an impl replaces runs through the
    /// passes (provided_default): its trait, the method, and the class fields declared before
    /// it, which the body may call on Self as parameters of its own.
    pub default_body: RefCell<Option<(DefId, DefId, Vec<String>)>>,
    /// Set when that default body allocates a vector of Self (exact.rs run): its function
    /// then takes the size of Self as a binder, which each instance binds.
    pub default_sized: std::cell::Cell<bool>,
    /// The Lean names (Trait.method) of the default bodies of this crate that take the size
    /// of Self.
    pub sized_defaults: RefCell<std::collections::BTreeSet<String>>,
    /// The async blocks of this crate that are stored futures, each with the Lean types of
    /// its output and captures (dynfut.rs), and the bodies the tables run, in order.
    pub dyn_blocks: RefCell<std::collections::HashMap<DefId, (String, Vec<String>)>>,
    pub dyn_codes: RefCell<Vec<crate::dynfut::DynCode>>,
    /// The local data types whose drop may drop a stored future, with the output types of
    /// those futures, computed once (dynfut.rs held).
    pub dyn_held: RefCell<Option<Vec<(String, Vec<String>)>>>,
    /// The coercions to fn pointer types in every body of the crate, read once, and the code
    /// types of the fn pointer types that generated code names (fnptr.rs).
    pub fn_coercions: RefCell<Option<Vec<crate::fnptr::Coercion<'tcx>>>>,
    pub fn_codes: RefCell<Vec<crate::fnptr::Code<'tcx>>>,
    /// The same for the imported crates (their reqs.txt lines "sized").
    pub imported_sized: std::collections::BTreeSet<String>,
    /// The owner types this crate gives Bytes::from_owner: Lean name to the Lean term of its
    /// type tag and core.mem.drop_glue with its destructor bound by name. Their destructors
    /// make the crate's OwnerDrops instance (assemble.rs).
    pub bytes_owners: RefCell<BTreeMap<String, (String, String)>>,
    /// The instances this crate writes for impls, as terms, with the keyword that declares
    /// each one unless it clashes (overlap.rs).
    pub overlap_insts: RefCell<Vec<(DefId, crate::overlap::Inst, &'static str)>>,
    /// Calls of trait methods at the impl rustc chose: the instance may be passed by name.
    /// Each with the Lean text of its goal, when it translates, and every impl rustc chose
    /// for the obligation.
    pub inst_calls: RefCell<Vec<crate::overlap::InstCall<'tcx>>>,
    /// Uses of the instance of an impl that Lean resolves on its own, each with its goal and
    /// every impl rustc chose for the obligation it belongs to.
    pub inst_uses: RefCell<Vec<crate::overlap::InstUse<'tcx>>>,
    /// The instances that the head of each call binds (overlap.rs HeadGroup).
    pub head_groups: RefCell<Vec<crate::overlap::HeadGroup<'tcx>>>,
    /// The data types of this crate whose destructor is generated (destructs.rs).
    pub generated_destructors: RefCell<Vec<DefId>>,
    /// The instances imported extracted crates wrote for impls (instance-terms.txt).
    pub imported_insts: Vec<crate::overlap::Inst>,
    /// The abbreviations of the hand models and of Core, which instance resolution unfolds.
    pub abbrevs: crate::overlap::Abbrevs,
    /// Names of classes, so that Class.Assoc reads as an associated type: those of the hand
    /// models and imported crates, and every one the translation names an associated type of.
    pub class_names: RefCell<std::collections::BTreeSet<String>>,
    /// Async blocks already checked: true when the block only reads tickets.
    pub ticket_blocks: RefCell<std::collections::HashMap<DefId, bool>>,
    /// The types of the locals each coroutine may keep across a suspension point, in the
    /// generics of its body (walk.rs saved_locals). None when the body cannot be read.
    pub saved_locals: RefCell<std::collections::HashMap<DefId, Option<Vec<ty::Ty<'tcx>>>>>,
    /// The Rust path of the body that is being extracted, for survey messages.
    pub current: RefCell<String>,
    /// The methods that reach the instance of their own impl (assemble.rs functions), by the
    /// Rust path of the method: the impl, and the function of the method's fixed point that
    /// the instance takes in the body (overlap.rs resolve writes NAME.of with it).
    pub knots: RefCell<std::collections::HashMap<String, (DefId, String)>>,
    pub ext_impls: RefCell<Vec<DefId>>,
    /// The impl behind each instance entry of the externals list.
    pub ext_impl_of: RefCell<BTreeMap<String, DefId>>,
    /// What the generated declarations give for each impl of another crate.
    pub impl_status: RefCell<std::collections::HashMap<DefId, String>>,
    /// The hand-model module that declares each name written directly in Lean.
    pub written: BTreeMap<String, String>,
    /// Heads of the instances that imported extracted crates define.
    pub imported_instances: std::collections::BTreeSet<String>,
    /// Names of the functions that imported extracted crates define from their Rust body.
    pub imported_funs: std::collections::BTreeSet<String>,
    /// Names of the data types that imported extracted crates define.
    pub imported_types: std::collections::BTreeSet<String>,
    /// The instance binders of the functions that imported extracted crates define, by Lean
    /// name, in the text form of xreqs.rs.
    pub imported_fn_reqs: BTreeMap<String, Vec<String>>,
    /// The types whose sizes those functions take as binders, by Lean name, in the text form
    /// of xreqs.rs (exact.rs size_need).
    pub imported_sizes: BTreeMap<String, Vec<String>>,
    /// The same for the instances of their extracted impls, by the key of the impl.
    pub imported_impl_reqs: BTreeMap<String, Vec<String>>,
    /// The binders of the destructor that an imported crate generated for each of its data
    /// types, by Lean name (reqs.txt, destructs.rs).
    pub imported_drop_reqs: BTreeMap<String, Vec<String>>,
    /// The type parameters that the Cell instance of each imported data type asks a Cell
    /// instance of, as generic indices, by Lean name (reqs.txt "cell" lines, cells.rs).
    pub imported_cells: BTreeMap<String, Vec<u32>>,
    /// The type parameters whose Cell instances the functions of imported extracted crates
    /// take as binders, by Lean name, as generic indices (reqs.txt "keep" lines, cells.rs).
    pub imported_keeps: BTreeMap<String, Vec<u32>>,
    /// The same for the destructors those crates generate for their data types, by the Lean
    /// name of the type (reqs.txt "dropkeep" lines).
    pub imported_drop_keeps: BTreeMap<String, Vec<u32>>,
    /// The data types of the imported crates whose destructor stays uninterpreted, by Lean name
    /// (reqs.txt "unknown_drop" lines, raw_rows.rs).
    pub imported_unknown_drops: std::collections::BTreeSet<String>,
    /// The roots of the imported crates whose callable has state, by Lean name, with the index
    /// of that parameter (reqs.txt "lend" lines, captures.rs lend_param_of).
    pub imported_lends: BTreeMap<String, usize>,
    /// The lent givers of the imported crates, by Lean name, with the parameters whose callable
    /// takes lent over its &mut arguments (reqs.txt "arglent" lines, fnstate.rs arg_lent_params).
    pub imported_arg_lents: BTreeMap<String, Vec<usize>>,
    /// The callable type parameters of each function of the imported crates whose Lean type is
    /// the plain function (reqs.txt "plain" lines, discards.rs plain_callables).
    pub imported_plain: BTreeMap<String, Vec<u32>>,
    /// Names of the data types this crate extracts, for the crates that import it.
    pub type_names: RefCell<Vec<String>>,
    /// Heads of the instances this crate extracts, for the crates that import it.
    pub instance_heads: RefCell<Vec<String>>,
    /// Future data types that need an await function.
    pub ext_awaits: RefCell<HashSet<DefId>>,
    /// Data types whose drop is emitted as a call of Type.drop.
    pub ext_drops: RefCell<HashSet<DefId>>,
    /// Data types with a drop model that a std model was given because their Destruct
    /// instance runs that model. The generated file states the equation (drop_checks).
    pub destruct_models: RefCell<HashSet<DefId>>,
    /// While a declaration is generated: the opaque type that stands for a hidden result
    /// type, and whether it was used.
    pub stub_hidden: RefCell<Option<String>>,
    pub stub_hidden_used: std::cell::Cell<bool>,
    /// Declared functions with a hidden result type: the function and the Lean text of
    /// that type.
    pub hidden_stubs: RefCell<Vec<(DefId, String)>>,
    /// The trait whose class is being generated, if any.
    pub in_class: RefCell<Option<DefId>>,
    /// While the class of a bound is generated: the associated types that the bound fixes,
    /// each with the Lean text of its type.
    pub class_pins: RefCell<Vec<(String, String)>>,
    /// The classes this crate generates for bounds that fix the associated types of a
    /// generated class: Lean name of the bound class, the trait, and the fixed types.
    pub pin_classes: RefCell<BTreeMap<String, (DefId, Vec<(String, String)>)>>,
    /// The bounds in scope of the item being translated. A type parameter bounded by
    /// Future<Output = T> translates to Future T.
    pub env: RefCell<Env<'tcx>>,
    /// Instances each local data type needs for the associated types in its fields.
    pub adt_req_memo: RefCell<std::collections::HashMap<DefId, Vec<ty::TraitRef<'tcx>>>>,
    /// Lean names that hand models or imported extracted crates already define.
    pub provided: std::collections::BTreeSet<String>,
    /// Fields and instances of the hand-written classes (stubs.rs).
    pub hand_classes: BTreeMap<String, Vec<(String, bool)>>,
    pub hand_instances: std::collections::BTreeSet<String>,
    /// The same instances as declared, with their names and numbered variables.
    pub hand_heads: Vec<crate::stubs::HandHead>,
    /// The heads among them of the instances declared with low priority.
    pub hand_low: std::collections::BTreeSet<String>,
    /// The heads of hand instances declared with default priority.
    pub hand_default: std::collections::BTreeSet<String>,
    /// Hand-written classes whose header takes an instance of another class.
    pub dependent_classes: std::collections::BTreeSet<String>,
    /// The type parameters whose destructors a hand-written function takes as binders.
    pub def_destructs: BTreeMap<String, Vec<String>>,
    /// The explicit parameters of a hand-written function that take a callable without state.
    pub def_callables: BTreeMap<String, Vec<usize>>,
    /// The destructor binders of a hand-written function at a type that is no type parameter.
    pub def_other_destructs: BTreeMap<String, Vec<String>>,
    /// The destructors a hand-written function runs through instances that Lean's search picks
    /// (stubs.rs open_destructs).
    pub def_open_destructs: BTreeMap<String, Vec<crate::stubs::OpenDrop>>,
    /// The type parameters whose output's destructor a hand-written function takes as binders.
    pub def_output_destructs: BTreeMap<String, Vec<String>>,
    /// The type parameters that a hand-written function takes as IntoIterator.Pinned.
    pub def_pins: BTreeMap<String, Vec<String>>,
    /// The types whose size a hand-written function takes as binders (exact.rs sized_args).
    pub def_sizes: BTreeMap<String, Vec<String>>,
    /// Fields of the classes that imported extracted crates generate (stubs.rs).
    pub imported_classes: BTreeMap<String, Vec<(String, bool)>>,
    /// Counts of how the instance arguments and drops of the generated code are decided, by
    /// kind (stats.rs). Written only when COMMONWARE_EXTRACT_STATS names a file.
    pub stats: RefCell<BTreeMap<String, usize>>,
}

/// What a trait reference needs: the local impls behind it, and the instances that only
/// the caller can supply.
#[derive(Clone, Default)]
pub struct Resolved<'tcx> {
    pub impls: Vec<DefId>,
    pub binders: Vec<ty::TraitRef<'tcx>>,
    /// The extracted impls behind the reference, each with the arguments it is used at. The
    /// instance of such an impl has binders of its own, which its user has to supply.
    pub uses: Vec<(DefId, ty::GenericArgs<'tcx>)>,
    /// The impl rustc chose for the reference itself, when that is an impl.
    pub top: Option<DefId>,
    /// Every impl chosen behind the reference with the reference it was chosen for, the top
    /// one included, each named by the use (overlap.rs HeadGroup). The flag says whether the
    /// Lean instance above it asks for it (Cx::asks). The depth counts the impls above it: the
    /// instance of an impl takes the instances below it as arguments.
    pub selected: Vec<(DefId, ty::TraitRef<'tcx>, bool, usize)>,
    /// Destructors of types whose drop runs no code in Rust while a type they hold does: a
    /// reference or a borrowing iterator is its referent in Lean, whose destructor of the
    /// referent would run code. The use binds each to core.marker.Destruct.none.
    pub silent: Vec<(ty::TraitRef<'tcx>, usize)>,
    /// Destructors of types with drop glue, with their depths: the use names each by the
    /// destructor of its type (destructs.rs).
    pub destructs: Vec<(ty::TraitRef<'tcx>, usize)>,
    /// Goals that rustc proves by a builtin impl (the clone of a tuple or a closure), with
    /// their depths: the use names each by the instance of builtin.rs.
    pub builtins: Vec<(ty::TraitRef<'tcx>, usize)>,
    /// Binders of the instance of an extracted impl that are the class of a bound fixing
    /// associated types (emit_fn::pin_class): the method whose bound it is, the bound over the
    /// impl's parameters, the bound at the use and its depth. The use binds that class.
    pub pins: Vec<(DefId, ty::TraitRef<'tcx>, ty::TraitRef<'tcx>, usize)>,
}

impl<'tcx> Resolved<'tcx> {
    /// Adds what an obligation below this one resolved, one level deeper.
    fn below(&mut self, nested: Resolved<'tcx>, asked: bool) {
        self.impls.extend(nested.impls);
        self.binders.extend(nested.binders);
        self.uses.extend(nested.uses);
        self.selected.extend(
            nested
                .selected
                .into_iter()
                .map(|(i, g, s, d)| (i, g, s && asked, d + 1)),
        );
        self.silent
            .extend(nested.silent.into_iter().map(|(g, d)| (g, d + 1)));
        self.destructs
            .extend(nested.destructs.into_iter().map(|(g, d)| (g, d + 1)));
        // A clause that the Lean instance above it does not take needs no builtin term.
        self.builtins.extend(
            nested
                .builtins
                .into_iter()
                .filter(|_| asked)
                .map(|(g, d)| (g, d + 1)),
        );
    }
}

impl<'a, 'tcx> Cx<'a, 'tcx> {
    pub fn new(tcx: TyCtxt<'tcx>, cfg: &'a CrateConfig) -> Self {
        Cx {
            tcx,
            cfg,
            fn_queue: Default::default(),
            fn_seen: Default::default(),
            adt_queue: Default::default(),
            adt_seen: Default::default(),
            externals: Default::default(),
            lean_names: Default::default(),
            proj_reqs: Default::default(),
            impls: Default::default(),
            impl_memo: Default::default(),
            outs: Default::default(),
            progress: Default::default(),
            failed_mir: Default::default(),
            fn_reqs: Default::default(),
            fn_pins: Default::default(),
            fn_sizes: Default::default(),
            size_needs: Default::default(),
            late_destructs: Default::default(),
            fn_cells: Default::default(),
            cell_needs: Default::default(),
            carrier: Default::default(),
            failures: Default::default(),
            ext_fns: Default::default(),
            ext_use_spans: Default::default(),
            unmodelled_impls: Default::default(),
            ext_adts: Default::default(),
            ext_dyns: Default::default(),
            dyn_debugs: Default::default(),
            rpitit_memo: Default::default(),
            ext_consts: Default::default(),
            open_adts: Default::default(),
            ext_traits: Default::default(),
            borrow_log: Default::default(),
            cell_memo: Default::default(),
            cell_params: Default::default(),
            dyn_blocks: Default::default(),
            dyn_codes: Default::default(),
            dyn_held: Default::default(),
            fn_coercions: Default::default(),
            fn_codes: Default::default(),
            raw_returns: Default::default(),
            kept_caps: Default::default(),
            companions: Default::default(),
            lend_variants: Default::default(),
            variant_lend: Default::default(),
            default_body: Default::default(),
            default_sized: Default::default(),
            sized_defaults: Default::default(),
            imported_sized: Default::default(),
            bytes_owners: Default::default(),
            overlap_insts: Default::default(),
            inst_calls: Default::default(),
            inst_uses: Default::default(),
            head_groups: Default::default(),
            generated_destructors: Default::default(),
            imported_insts: Default::default(),
            abbrevs: Default::default(),
            class_names: Default::default(),
            ticket_blocks: Default::default(),
            saved_locals: Default::default(),
            current: Default::default(),
            knots: Default::default(),
            ext_impls: Default::default(),
            ext_impl_of: Default::default(),
            impl_status: Default::default(),
            written: Default::default(),
            imported_instances: Default::default(),
            imported_funs: Default::default(),
            imported_types: Default::default(),
            imported_fn_reqs: Default::default(),
            imported_sizes: Default::default(),
            imported_impl_reqs: Default::default(),
            imported_drop_reqs: Default::default(),
            imported_cells: Default::default(),
            imported_keeps: Default::default(),
            imported_drop_keeps: Default::default(),
            imported_unknown_drops: Default::default(),
            imported_lends: Default::default(),
            imported_arg_lents: Default::default(),
            imported_plain: Default::default(),
            type_names: Default::default(),
            instance_heads: Default::default(),
            ext_awaits: Default::default(),
            ext_drops: Default::default(),
            destruct_models: Default::default(),
            adt_req_memo: Default::default(),
            env: Default::default(),
            in_class: Default::default(),
            class_pins: Default::default(),
            pin_classes: Default::default(),
            stub_hidden: Default::default(),
            stub_hidden_used: Default::default(),
            hidden_stubs: Default::default(),
            provided: Default::default(),
            hand_classes: Default::default(),
            hand_instances: Default::default(),
            hand_heads: Default::default(),
            hand_low: Default::default(),
            hand_default: Default::default(),
            dependent_classes: Default::default(),
            def_destructs: Default::default(),
            def_callables: Default::default(),
            def_other_destructs: Default::default(),
            def_open_destructs: Default::default(),
            def_output_destructs: Default::default(),
            def_pins: Default::default(),
            def_sizes: Default::default(),
            imported_classes: Default::default(),
            stats: Default::default(),
        }
    }

    /// The source location of span, as in an error message, without the paths of this machine.
    pub fn loc(&self, span: Span) -> String {
        self.portable(&self.tcx.sess.source_map().span_to_diagnostic_string(span))
    }

    /// The text without the paths of this machine (portable.rs).
    pub fn portable(&self, text: &str) -> String {
        let dir = self
            .tcx
            .sess
            .opts
            .working_dir
            .local_path()
            .map(|p| p.to_string_lossy().into_owned());
        crate::portable::portable(text, dir.as_deref())
    }

    /// Formats an error with the source location of span.
    pub fn err<T>(&self, span: Span, msg: impl AsRef<str>) -> Res<T> {
        Err(format!("{}: {}", self.loc(span), msg.as_ref()))
    }

    pub fn class(&self, def_id: DefId) -> Res<Class> {
        // A closure or coroutine body is part of the function that contains it. It is only
        // ever reached from that function, so it is extracted with it.
        if def_id.is_local() && self.tcx.is_closure_like(def_id) {
            return Ok(Class::Extract);
        }
        let path = names::rust_path(&names::path(self.tcx, def_id)?);
        if any_glob(&self.cfg.erase, &path) {
            return Ok(Class::Erased);
        }
        if !def_id.is_local() || any_glob(&self.cfg.opaque, &path) || self.bodiless(def_id) {
            return Ok(Class::External);
        }
        Ok(Class::Extract)
    }

    /// True for a function whose Lean definition is generated from its Rust body, here or in
    /// an imported crate. Such a definition follows the conventions of extracted code
    /// exactly, where a hand model follows the documented convention of its kind.
    pub fn is_generated(&self, def_id: DefId) -> Res<bool> {
        if def_id.is_local() {
            return Ok(self.class(def_id)? == Class::Extract);
        }
        Ok(self.imported_funs.contains(&self.lean_name(def_id)?))
    }

    /// True for a data type whose Lean definition an imported crate generates from its Rust
    /// definition. The instance binders of that definition are computed the same way here.
    pub fn is_imported_type(&self, def_id: DefId) -> Res<bool> {
        Ok(!def_id.is_local()
            && !self.imported_types.is_empty()
            && self.imported_types.contains(&self.lean_name(def_id)?))
    }

    /// True for an intrinsic and for a foreign item. Neither has a Rust body. MIR building
    /// still gives an intrinsic a placeholder body, which must never be translated: it would
    /// become a definition that always panics. Such an item is a named primitive: a
    /// declaration, with a meaning written directly where a proof needs one.
    pub fn bodiless(&self, def_id: DefId) -> bool {
        self.tcx.intrinsic(def_id).is_some() || self.tcx.is_foreign_item(def_id)
    }

    /// True for a method with a default body in a trait of this crate, when no opaque
    /// pattern covers the method. Such a method is extracted from that body as a function
    /// of its own over any instance of the trait, and the class of the trait has no field
    /// for it. See provided_is_final for what that relies on.
    pub fn provided_extracted(&self, def: DefId) -> bool {
        self.provided_local(def) && !self.provided_replaced(def)
    }

    /// True for a method with a default body in a trait of this crate, when no opaque
    /// pattern covers the method and an impl replaces it. Such a method stays a field of the
    /// class, without a default there. Its default body is extracted as Trait.method.default,
    /// a function of the fields the class declares before it, and the instance of every impl
    /// that does not replace the method sets the field to that function (assemble.rs).
    ///
    /// ```text
    ///  Rust   fn read_vec(buf, len, cfg) { .. Self::read_cfg(buf, cfg)? .. }   (in trait Read)
    ///  Lean   def Read.read_vec.default {Self} {Cfg} .. (read_cfg : ..) (buf) (len) (cfg) := ..
    ///         instance : Read U16 where .. read_vec := Read.read_vec.default (Self := U16)
    ///           (Cfg := Unit) (read_cfg := U16.Read.read_cfg)
    /// ```
    pub fn provided_default(&self, def: DefId) -> bool {
        self.provided_local(def) && self.provided_replaced(def)
    }

    /// A method with a default body in a trait of this crate that no opaque pattern covers.
    fn provided_local(&self, def: DefId) -> bool {
        let tcx = self.tcx;
        def.is_local()
            && tcx.def_kind(def) == rustc_hir::def::DefKind::AssocFn
            && tcx.trait_of_assoc(def).is_some()
            && tcx.defaultness(def).has_value()
            && matches!(self.class(def), Ok(Class::Extract))
    }

    /// True when an impl that this crate sees replaces the provided method def.
    pub fn provided_replaced(&self, def: DefId) -> bool {
        let tcx = self.tcx;
        let Some(trait_id) = tcx.trait_of_assoc(def) else {
            return false;
        };
        tcx.all_impls(trait_id).any(|imp| {
            tcx.associated_items(imp)
                .in_definition_order()
                .any(|a| a.trait_item_def_id() == Some(def))
        })
    }

    /// Checks that no impl replaces a provided method that is extracted from its default
    /// body. A call through the trait then runs that body for every type.
    pub fn provided_is_final(&self, def: DefId, span: Span) -> Res<()> {
        let tcx = self.tcx;
        let Some(trait_id) = tcx.trait_of_assoc(def) else {
            return Ok(());
        };
        for imp in tcx.all_impls(trait_id) {
            let replaced = tcx
                .associated_items(imp)
                .in_definition_order()
                .any(|a| a.trait_item_def_id() == Some(def));
            if replaced {
                return self.err(
                    span,
                    format!(
                        "{} is extracted from its default body, but {} replaces it",
                        tcx.def_path_str(def),
                        tcx.def_path_str(imp)
                    ),
                );
            }
        }
        Ok(())
    }

    /// The Lean name of an item. Two items with one name are an error.
    pub fn lean_name(&self, def_id: DefId) -> Res<String> {
        let mut name = names::lean_path(&names::path(self.tcx, def_id)?);
        // A structure field owns the name Type.field in Lean. A method of the same name
        // takes a prime, which no Rust identifier contains.
        if let Some(imp) = self.tcx.inherent_impl_of_assoc(def_id) {
            let self_ty = self
                .tcx
                .type_of(imp)
                .instantiate_identity()
                .skip_normalization();
            if let rustc_middle::ty::Adt(adt, _) = self_ty.kind() {
                let item = self.tcx.item_name(def_id);
                // Only a field the Lean structure can have counts: one of a local type, of a
                // type that an imported crate extracted, of any Commonware type (extracted in its
                // own crate where no hand model stands for it, so every crate names the method
                // alike), or a public one of another crate.
                let commonware = self
                    .tcx
                    .crate_name(adt.did().krate)
                    .as_str()
                    .starts_with("commonware_");
                let whole =
                    adt.did().is_local() || commonware || self.is_imported_type(adt.did())?;
                // A field has the Lean name that verification/fields.toml gives it.
                let mut clash = false;
                if adt.is_struct() {
                    for f in adt
                        .non_enum_variant()
                        .fields
                        .iter()
                        .filter(|f| whole || f.vis.is_public())
                    {
                        clash |= crate::fields::name(self.tcx, f)?
                            == crate::emit::field_ident(item.as_str());
                    }
                }
                if clash {
                    name.push_str("'");
                }
            }
        }
        let mut map = self.lean_names.borrow_mut();
        if let Some(prev) = map.get(&name) {
            if *prev != def_id {
                return Err(format!(
                    "{} and {} both map to the Lean name {name}",
                    self.tcx.def_path_str(*prev),
                    self.tcx.def_path_str(def_id)
                ));
            }
        } else {
            map.insert(name.clone(), def_id);
        }
        Ok(name)
    }

    /// Records a referenced item that needs a hand model.
    /// True when a hand model has an instance of Commonware.Std.Lends for the handle type
    /// with this Lean name: what a value of it leaves in the place it borrows (DESIGN.md 4.4).
    pub fn has_lends(&self, name: &str) -> bool {
        self.has_instance("Commonware.Std.Lends", name)
    }

    /// True when a hand model has an instance of the class whose first argument is the type
    /// with this Lean name.
    pub fn has_instance(&self, class: &str, name: &str) -> bool {
        let class = format!("{class} ");
        self.hand_instances
            .iter()
            .filter_map(|h| h.strip_prefix(class.as_str()))
            .any(|rest| {
                let rest = rest.strip_prefix('(').unwrap_or(rest);
                rest.strip_prefix(name)
                    .is_some_and(|after| after.is_empty() || after.starts_with([' ', ')']))
            })
    }

    pub fn external(&self, lean: &str, rust: String) {
        // Core defines Result itself (DESIGN.md section 4.3).
        if lean == "core.result.Result" {
            return;
        }
        self.externals
            .borrow_mut()
            .entry(lean.to_string())
            .or_insert(rust);
    }

    /// Queues a local function-like item for extraction.
    pub fn want_fn(&self, def_id: DefId) {
        if self.fn_seen.borrow_mut().insert(def_id) {
            self.fn_queue.borrow_mut().push(def_id);
        }
    }

    /// Queues a local data type for extraction.
    pub fn want_adt(&self, def_id: DefId) {
        if self.adt_seen.borrow_mut().insert(def_id) {
            self.adt_queue.borrow_mut().push(def_id);
        }
    }
}

/// Demand-driven discovery of trait impls (DESIGN.md section 4.2).
impl<'a, 'tcx> Cx<'a, 'tcx> {
    /// A trait that needs no instance: markers, auto traits and closure bounds.
    pub fn is_marker(&self, trait_id: DefId) -> bool {
        let tcx = self.tcx;
        !self.is_destruct(trait_id)
            && (tcx.trait_is_auto(trait_id) || tcx.is_fn_trait(trait_id) || self.no_items(trait_id))
    }

    /// True for core::marker::Destruct, the trait of every type that can be dropped. The
    /// extractor uses it as the obligation "the destructor of this type" (DESIGN.md 5): its
    /// class has the destructor as a method, and a drop of a value asks for it.
    pub fn is_destruct(&self, trait_id: DefId) -> bool {
        self.tcx.lang_items().destruct_trait() == Some(trait_id)
    }

    /// True for a trait without items of its own. A trait alias has none by construction,
    /// and rustc cannot even be asked for them.
    pub fn no_items(&self, trait_id: DefId) -> bool {
        let tcx = self.tcx;
        tcx.def_kind(trait_id) == rustc_hir::def::DefKind::TraitAlias
            || tcx.associated_item_def_ids(trait_id).is_empty()
    }

    /// Makes the bounds of an item the ones in scope and returns the previous ones.
    pub fn enter(&self, def: DefId) -> Env<'tcx> {
        let root = self.tcx.typeck_root_def_id(def);
        use ty::CallerBoundsIterator as _;
        let clauses = self
            .tcx
            .param_env(root)
            .caller_bounds()
            .non_trait_clauses()
            .iter()
            .collect();
        std::mem::replace(
            &mut *self.env.borrow_mut(),
            Env {
                clauses,
                root: Some(root),
            },
        )
    }

    /// Queues a local trait impl. Its methods are extracted and it becomes an instance.
    pub fn want_impl(&self, imp: DefId) {
        if !self.impls.borrow().contains(&imp) {
            self.impls.borrow_mut().push(imp);
            for item in self.tcx.associated_items(imp).in_definition_order() {
                if !item.is_fn() {
                    continue;
                }
                // A method that an opaque pattern cuts off is declared, not extracted. The
                // instance then points at the declaration.
                if matches!(self.class(item.def_id), Ok(Class::Extract)) {
                    self.want_fn(item.def_id);
                } else if let Ok(name) = self.lean_name(item.def_id) {
                    self.ext_fns.borrow_mut().entry(name).or_insert((
                        item.def_id,
                        Vec::new(),
                        false,
                    ));
                }
            }
        }
    }

    /// Resolves a trait reference the way rustc does. When an impl is selected, Lean finds
    /// its instance, so the reference needs no binder, and the where clauses of the impl
    /// are resolved in turn. Local impls are queued and returned, so the user can be ordered
    /// after their instances. Impls of other crates and of opaque items are recorded as
    /// externals. A reference that rustc resolves from the bounds in scope, or cannot
    /// resolve yet, becomes an instance binder.
    pub fn need_impl(
        &self,
        tr: ty::TraitRef<'tcx>,
        tenv: ty::TypingEnv<'tcx>,
        span: Span,
    ) -> Res<Resolved<'tcx>> {
        use rustc_middle::{traits::ImplSource, ty::TypeVisitableExt};
        let tcx = self.tcx;
        if self.is_marker(tr.def_id) {
            return Ok(Resolved::default());
        }
        if self.is_destruct(tr.def_id) {
            // The type as rustc normalizes it where it is dropped: an associated type of a
            // known impl is the type the impl gives it.
            let ty = tcx
                .try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(tr.self_ty()))
                .unwrap_or(tr.self_ty());
            // The impl Trait result of a generated function is its hidden type in Lean.
            let ty = crate::destructs::hidden(self, ty)?;
            let ty = crate::destructs::open_hidden_results(self, tenv, ty);
            crate::stubgen::rpitit_binder(self, ty, span)?;
            // A destructor that a binder of a callee takes is asked here at the caller's type,
            // so a generic body cannot hide a drop that skips code (discards.rs skipped).
            if let Some(why) = crate::discards::skipped(self, tenv, ty, 0)? {
                return self.err(
                    span,
                    format!("a drop of a value of type {ty} is not modelled: {why}"),
                );
            }
            let tr = ty::TraitRef::new(tcx, tr.def_id, [ty]);
            // Silent: rustc gives the type no drop glue, while a type it holds runs code or Lean
            // writes it as a content, whose destructor of the content would run code.
            if !ty.needs_drop(tcx, tenv) {
                let mut held = crate::stats::erased(self, tr).is_some();
                for part in ty.walk().filter_map(|a| a.as_type()).filter(|t| *t != ty) {
                    held = held || crate::drops::runs_code(self, tenv, part, 0)?;
                }
                if held {
                    return Ok(Resolved {
                        silent: vec![(tr, 0)],
                        ..Default::default()
                    });
                }
            } else if let Some(r) = crate::drops::held_referent(self, tenv, ty, 0)? {
                // Rust drops the value and not the referent of r. The Lean destructor of the value
                // drops every part of its Lean type, where r is its referent.
                return self.err(span, format!("a drop of {ty} would run in Lean the destructor of the value that {r} points to: Lean writes the reference as its referent, and the destructor of the whole drops each part"));
            }
            // Lean finds the destructor of a known type by its instance. Only the caller
            // knows the destructor of a type parameter or an associated type, so each one
            // that the drop reaches becomes a binder.
            let mut leaves = Vec::new();
            crate::drops::drop_leaves(self, tenv, tr.self_ty(), 0, &mut leaves)?;
            let binders = leaves
                .into_iter()
                .map(|t| ty::TraitRef::new(tcx, tr.def_id, [t]))
                .collect();
            // A definition that drops a value follows the Drop impls the drop runs, whose
            // instances wire the destructors (assemble.rs).
            let mut wired = Vec::new();
            crate::drops::drop_impls(self, tenv, tr.self_ty(), 0, &mut wired)?;
            let impls = wired.into_iter().map(|(imp, _)| imp).collect();
            // The destructor of a type parameter or an associated type is the binder itself. A
            // parameter that is a future or a callable is a Lean future or function, and the
            // hidden result type of a declared function has a declared destructor: destructs.rs
            // names those.
            let leaf = matches!(ty.kind(), ty::Param(_) | ty::Alias(..))
                && !crate::destructs::named_leaf(self, ty)?;
            let destructs = if leaf { Vec::new() } else { vec![(tr, 0)] };
            return Ok(Resolved {
                impls,
                binders,
                destructs,
                ..Default::default()
            });
        }
        let Ok(tr) = tcx.try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(tr)) else {
            return Ok(Resolved {
                binders: vec![tr],
                ..Default::default()
            });
        };
        // The impl Trait result of a generated function is its hidden type in Lean, where rustc's
        // codegen selects the impl.
        let tr = crate::destructs::reveal_all(self, tenv, tr);
        crate::stubgen::rpitit_binder(self, tr.self_ty(), span)?;
        let key = (tr, tenv);
        if let Some(done) = self.impl_memo.borrow().get(&key) {
            return Ok(done.clone());
        }
        // Guard against a cycle through where clauses.
        self.impl_memo.borrow_mut().insert(key, Resolved::default());
        let mut found = Resolved::default();
        // The hidden result type of a declared function has an instance per bound, by name
        // (stubgen.rs hidden_instances): the opaque item stands for the impl.
        if let ty::Alias(
            _,
            ty::AliasTy {
                kind: ty::AliasTyKind::Opaque { def_id },
                ..
            },
        ) = tr.self_ty().kind()
        {
            if self.future_output(tr.self_ty()).is_none()
                && self.declared_hidden(*def_id)?.is_some()
            {
                found.top = Some(*def_id);
                found.selected.push((*def_id, tr, true, 0));
                self.impl_memo.borrow_mut().insert(key, found.clone());
                return Ok(found);
            }
        }
        let selected = tcx.codegen_select_candidate(tenv.as_query_input(tr));
        // A type that translates to Future T has the generated instance for Future T.
        let lean_future = Some(tr.def_id) == tcx.lang_items().future_trait()
            && self.future_output(tr.self_ty()).is_some();
        if !matches!(
            selected,
            Ok(ImplSource::UserDefined(_) | ImplSource::Builtin(..))
        ) && tr.has_param()
            && !lean_future
        {
            // Only the caller can supply this instance.
            found.binders.push(tr);
        }
        if let Ok(ImplSource::UserDefined(data)) = selected {
            let imp = data.impl_def_id;
            crate::arcs::wrapper_from(self, tr, tenv, span)?;
            if let Some(content) =
                crate::types::wrapper_content(tcx, tr.self_ty()).filter(|_| imp.is_local())
            {
                // An impl of this crate on a wrapper that Lean writes as its content cannot be
                // an instance of its own: its head would be the head of an impl at the content,
                // and nothing says that the two impls agree. A counted Arc is a type of its own.
                if crate::arcs::counted(self, tr.self_ty())?.is_none() {
                    return self.err(span, format!("rustc chose {}, an impl of this crate for {}, which Lean writes as its content {content}: no instance can stand for this impl apart from the impls at {content}", tcx.def_path_str(imp), tr.self_ty()));
                }
            }
            let class = if imp.is_local() {
                self.class(imp)?
            } else {
                Class::External
            };
            if class != Class::Erased {
                found.top = Some(imp);
                found.selected.push((imp, tr, true, 0));
            }
            match class {
                Class::Extract => {
                    crate::exact::impl_evidence(self, tenv, imp, data.args, span)?;
                    self.want_impl(imp);
                    found.impls.push(imp);
                    found.uses.push((imp, data.args));
                }
                Class::External => {
                    crate::exact::fmt_model(self, tr, imp, span)?;
                    crate::exact::flat_map_impl(self, tenv, imp, data.args, span)?;
                    if !imp.is_local()
                        && self
                            .imported_impl_reqs
                            .contains_key(&crate::xreqs::impl_key(tcx, imp))
                    {
                        found.uses.push((imp, data.args));
                    }
                    let what = format!("impl {}", tcx.def_path_str(imp));
                    self.external(&format!("instance {tr}"), what);
                    self.ext_impl_of
                        .borrow_mut()
                        .insert(format!("instance {tr}"), imp);
                    if !self.ext_impls.borrow().contains(&imp) {
                        self.ext_impls.borrow_mut().push(imp);
                    }
                }
                Class::Erased => {}
            }
            for clause in tcx.clauses_of(imp).instantiate(tcx, data.args).clauses {
                let Some(t) = clause
                    .skip_normalization()
                    .as_trait_clause()
                    .and_then(|t| t.no_bound_vars())
                else {
                    continue;
                };
                let nested = self.need_impl(t.trait_ref, tenv, span)?;
                let asked = self.asks(imp, tr, t.trait_ref)?;
                found.below(nested, asked);
            }
            // A hand class whose header takes the instances of the trait's supertraits
            // (IndexMut takes Index): each is the instance of the impl rustc chose for that
            // supertrait, bound outside the instance of tr.
            if self.dependent_classes.contains(&self.lean_name(tr.def_id)?) {
                for sup in self.supertraits(tr) {
                    let nested = self.need_impl(sup, tenv, span)?;
                    found.below(nested, true);
                }
            }
        }
        // A builtin impl of Clone has a term by name (builtin.rs), whose instance arguments are
        // the clones of the parts of a tuple. A Lean future has the instance generated for it,
        // whether rustc proves the goal by a builtin impl (a coroutine) or from bounds (an
        // impl Future result, a parameter bounded by Future).
        if let Ok(ImplSource::Builtin(..)) = selected {
            if Some(tr.def_id) == tcx.lang_items().clone_trait() {
                found.builtins.push((tr, 0));
                if let ty::Tuple(parts) = tr.self_ty().kind() {
                    for part in parts.iter() {
                        let nested =
                            self.need_impl(ty::TraitRef::new(tcx, tr.def_id, [part]), tenv, span)?;
                        found.below(nested, true);
                    }
                }
            } else if lean_future || matches!(tr.self_ty().kind(), ty::Dynamic(..)) {
                // A trait object's impl of its trait or a supertrait is its vtable: the term of
                // builtin.rs, or refused there.
                found.builtins.push((tr, 0));
            }
        } else if lean_future && !matches!(selected, Ok(ImplSource::UserDefined(_))) {
            found.builtins.push((tr, 0));
        }
        self.impl_memo.borrow_mut().insert(key, found.clone());
        Ok(found)
    }

    /// Whether the instance Lean finds for tr, for which rustc chose imp, asks for the instance
    /// of clause, a where clause of imp. An impl at a wrapper of a type parameter (impl<T> C for
    /// &T, Box<T>, Pin<P>) whose head no hand instance has is no instance of its own: Lean's goal
    /// is the goal at the content, so Lean asks only for clauses of the same class there.
    ///
    /// ```text
    ///  rustc: Pin<Box<dyn Future>>: Future  by impl<P> Future for Pin<P>
    ///         where P: DerefMut, P::Target: Future
    ///  Lean:  Future (Future R)             asks Future at the content, never DerefMut
    /// ```
    pub fn asks(
        &self,
        imp: DefId,
        tr: ty::TraitRef<'tcx>,
        clause: ty::TraitRef<'tcx>,
    ) -> Res<bool> {
        let tcx = self.tcx;
        if clause.def_id == tr.def_id || self.is_marker(clause.def_id) {
            return Ok(true);
        }
        let own = tcx
            .impl_trait_ref(imp)
            .instantiate_identity()
            .skip_normalization();
        let param = |t: ty::Ty<'tcx>| {
            matches!(t.kind(), ty::Param(_))
                || crate::types::wrapper_content(tcx, t)
                    .is_some_and(|c| matches!(c.kind(), ty::Param(_)))
        };
        if !crate::types::wrapper_content(tcx, own.self_ty())
            .is_some_and(|c| matches!(c.kind(), ty::Param(_)))
        {
            return Ok(true);
        }
        // The head such an instance would have: the class at type parameters only.
        let mut shape = self.lean_name(own.def_id)?;
        for t in own.args.iter().filter_map(|a| a.as_type()) {
            if !param(t) {
                return Ok(true);
            }
            shape.push_str(" _");
        }
        Ok(self.hand_instances.contains(&shape))
    }

    /// The binders of the instance of an extracted impl, over the parameters of the impl.
    ///
    /// ```text
    ///  impl<B: Blob> T for W<B> { fn m(self) { drop(self.blob) } }
    ///  instance {B} [Blob B] [Destruct B] : T (W B)        binders: what its methods use
    /// ```
    ///
    /// A definition that uses the instance at W<X> has to supply them at X, or Lean would
    /// search for them on its own and could settle for an instance of lower priority.
    pub fn impl_reqs(&self, imp: DefId, span: Span) -> Res<Vec<ty::TraitRef<'tcx>>> {
        let tcx = self.tcx;
        if !imp.is_local() {
            let Some(texts) = self
                .imported_impl_reqs
                .get(&crate::xreqs::impl_key(tcx, imp))
            else {
                return Ok(Vec::new());
            };
            return self.decode_reqs(texts, &tcx.def_path_str(imp), span);
        }
        use rustc_middle::ty::TypeVisitableExt;
        let own = tcx.generics_of(imp).count() as u32;
        let mut out = Vec::new();
        for item in tcx
            .associated_items(imp)
            .in_definition_order()
            .filter(|a| a.is_fn())
        {
            if !matches!(self.class(item.def_id), Ok(Class::Extract)) {
                continue;
            }
            for tr in crate::extract::reqs_of(self, item.def_id)? {
                // A binder over a parameter of the method belongs to the field, not to the
                // instance.
                let of_impl = tr.args.iter().flat_map(|g| g.walk()).all(|g| {
                    !matches!(g.as_type().map(|t| t.kind()), Some(ty::Param(p)) if p.index >= own)
                });
                if of_impl && tr.has_param() && !self.is_marker(tr.def_id) && !out.contains(&tr) {
                    out.push(tr);
                }
            }
        }
        // The fields set from generated default bodies ask for what they bind.
        for tr in crate::assemble::default_reqs(self, imp, span)? {
            if tr.has_param() && !out.contains(&tr) {
                out.push(tr);
            }
        }
        Ok(out)
    }

    /// The bounds that the extracted methods of a local impl take as the class of the bound
    /// (emit_fn.rs pinned), each with its method. The instance of the impl takes those over the
    /// impl's parameters as binders of that class (assemble.rs).
    pub fn impl_pins(&self, imp: DefId) -> Vec<(DefId, ty::TraitRef<'tcx>)> {
        if !imp.is_local() {
            return Vec::new();
        }
        let pins = self.fn_pins.borrow();
        let methods = self
            .tcx
            .associated_items(imp)
            .in_definition_order()
            .filter(|a| a.is_fn())
            .map(|a| a.def_id);
        methods
            .flat_map(|m| pins.get(&m).into_iter().flatten().map(move |p| (m, *p)))
            .collect()
    }

    /// The binders of a function that an imported extracted crate defines, over the
    /// parameters of the function. None for any other function.
    pub fn imported_reqs(&self, def: DefId, span: Span) -> Res<Option<Vec<ty::TraitRef<'tcx>>>> {
        if def.is_local() || self.imported_fn_reqs.is_empty() {
            return Ok(None);
        }
        let name = self.lean_name(def)?;
        let Some(texts) = self.imported_fn_reqs.get(&name) else {
            return Ok(None);
        };
        self.decode_reqs(texts, &name, span).map(Some)
    }

    fn decode_reqs(
        &self,
        texts: &[String],
        what: &str,
        span: Span,
    ) -> Res<Vec<ty::TraitRef<'tcx>>> {
        let mut out = Vec::new();
        for text in texts {
            if text == crate::xreqs::UNKNOWN {
                return self.err(span, format!("the crate of {what} could not write its instance binders, so it cannot be used from here"));
            }
            match crate::xreqs::decode(self.tcx, text) {
                Ok(tr) => out.push(tr),
                Err(e) => return self.err(span, format!("instance binders of {what}: {e}")),
            }
        }
        Ok(out)
    }

    /// The supertraits of a trait reference that need an instance, transitively.
    pub fn supertraits(&self, tr: ty::TraitRef<'tcx>) -> Vec<ty::TraitRef<'tcx>> {
        let tcx = self.tcx;
        let mut out: Vec<ty::TraitRef<'tcx>> = Vec::new();
        let mut work = vec![tr];
        while let Some(t) = work.pop() {
            for item in tcx
                .explicit_super_clauses_of(t.def_id)
                .iter_instantiated_copied(tcx, t.args)
            {
                let (clause, _) = item.skip_normalization();
                let Some(sup) = clause.as_trait_clause().and_then(|c| c.no_bound_vars()) else {
                    continue;
                };
                let sup = sup.trait_ref;
                if sup != tr && !out.contains(&sup) {
                    work.push(sup);
                    if !self.is_marker(sup.def_id) && !self.is_destruct(sup.def_id) {
                        out.push(sup);
                    }
                }
            }
        }
        out
    }

    /// True for a generated class that has a field besides its associated types. Lean
    /// cannot build an instance of such a class from the types alone.
    pub fn class_has_methods(&self, trait_id: DefId) -> Res<bool> {
        let tcx = self.tcx;
        let name = self.lean_name(trait_id)?;
        let fns: Vec<DefId> = tcx
            .associated_items(trait_id)
            .in_definition_order()
            .filter(|a| a.is_fn())
            .map(|a| a.def_id)
            .collect();
        if trait_id.is_local() {
            return Ok(fns.iter().any(|f| !self.provided_extracted(*f)));
        }
        if self.hand_classes.contains_key(&name) || !self.provided.contains(&name) {
            return Ok(false);
        }
        // The class of an imported crate. A provided method that crate extracted from its
        // default body is a function, every other method is a field.
        let field = |f: &DefId| {
            !self.imported_funs.contains(&format!(
                "{name}.{}",
                names::ident(tcx.item_name(*f).as_str())
            ))
        };
        Ok(fns.iter().any(field))
    }

    /// True for a trait whose class is generated: no hand model declares it.
    pub fn generated_class(&self, trait_id: DefId) -> Res<bool> {
        Ok(!self.hand_classes.contains_key(&self.lean_name(trait_id)?))
    }

    /// need_impl, and what the instances behind the reference ask for in turn.
    pub fn need_all(
        &self,
        tr: ty::TraitRef<'tcx>,
        tenv: ty::TypingEnv<'tcx>,
        span: Span,
    ) -> Res<Resolved<'tcx>> {
        let tcx = self.tcx;
        let mut out = Resolved::default();
        let mut seen: HashSet<(DefId, ty::GenericArgs<'tcx>)> = HashSet::new();
        // Each obligation with the depth of the instance whose binder it is.
        let mut work = vec![(tr, 0)];
        let mut first = true;
        while let Some((tr, base)) = work.pop() {
            let found = self.need_impl(tr, tenv, span)?;
            if std::mem::take(&mut first) {
                out.top = found.top;
            }
            out.binders.extend(found.binders);
            out.impls.extend(found.impls);
            out.selected.extend(
                found
                    .selected
                    .iter()
                    .map(|(i, g, s, d)| (*i, *g, *s, d + base)),
            );
            out.silent
                .extend(found.silent.into_iter().map(|(g, d)| (g, d + base)));
            out.destructs
                .extend(found.destructs.into_iter().map(|(g, d)| (g, d + base)));
            out.builtins
                .extend(found.builtins.into_iter().map(|(g, d)| (g, d + base)));
            for (imp, args) in found.uses {
                if !seen.insert((imp, args)) {
                    continue;
                }
                let depth = found
                    .selected
                    .iter()
                    .find(|s| s.0 == imp)
                    .map_or(0, |s| s.3)
                    + base
                    + 1;
                // impl_reqs extracts the methods first, which records their pins.
                let reqs = self.impl_reqs(imp, span)?;
                let pins = self.impl_pins(imp);
                for r in reqs {
                    let at = ty::EarlyBinder::bind(tcx, r)
                        .instantiate(tcx, args)
                        .skip_normalization();
                    if let Some((m, _)) = pins.iter().find(|(_, p)| *p == r) {
                        out.pins.push((*m, r, at, depth));
                    }
                    work.push((at, depth));
                }
            }
        }
        Ok(out)
    }
}

impl<'a, 'tcx> Cx<'a, 'tcx> {
    /// An error in type translation. In survey mode it is recorded and a placeholder type is
    /// returned, so the body goes on and reports what else it hits.
    pub fn ty_err(&self, span: Span, msg: impl AsRef<str>) -> Res<String> {
        if std::env::var_os("COMMONWARE_EXTRACT_KEEP_GOING").is_none() {
            return self.err(span, msg);
        }
        // The failure names the body it was found in, like a failure of the body itself.
        let e = format!(
            "{}: {}",
            self.current.borrow(),
            self.err::<()>(span, msg).unwrap_err()
        );
        if !self.failures.borrow().contains(&e) {
            self.failures.borrow_mut().push(e);
        }
        Ok("Unsupported".into())
    }
}
