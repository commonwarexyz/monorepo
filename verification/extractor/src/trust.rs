//! Writes TRUSTED-RULES.md: every extractor rule and table entry a reviewer must trust, and
//! every entry of the trusted lists of targets.toml with its reason. extract.sh writes it and
//! check.sh compares it, so the page follows the tables it is made from.

use std::fmt::Write as _;

/// Each rule that decides what generated code means, with its file and the one sentence a
/// reviewer must trust for it. Everything else in the rule is checked by the extractor.
const RULES: &[(&str, &str, &str)] = &[
    (
        "walk",
        "walk.rs",
        "A value of a type holds exactly the parts the walk visits: every field of every variant, every element, every capture, every type argument, every local a coroutine may keep at a suspension point and, where a rule asks, every referent. A raw pointer owns nothing.",
    ),
    (
        "gate",
        "gate.rs",
        "A value whose parts include no callable, future, mutable reference, raw pointer, type that is not Freeze, type parameter, trait object or opaque type gives code it is handed no way to act on the model. Every rule that deletes a value or hands it to deleted or assumed code asks this, and whether its drop runs code.",
    ),
    (
        "std items",
        "drops.rs is_std_item",
        "core, alloc and std are the crates that define the lang items Sized and owned_box and the diagnostic item HashMap, and a path inside them names one item.",
    ),
    (
        "std drops",
        "drops.rs STD_QUIET",
        "The destructor of each type in the table below releases memory and drops the values of its type arguments, and does nothing else.",
    ),
    (
        "quiet_drop",
        "drops.rs drop_code",
        "The destructor of a type a quiet_drop entry names releases memory and drops what its type arguments hold. A type with a Drop impl of its own, or a field whose drop runs code, is refused unless an entry names it exactly.",
    ),
    (
        "no_drop",
        "drops.rs drop_code",
        "A no_drop entry names a hand-modelled type whose own destructor and fields run no code the model could observe. What it holds through its type arguments is checked, and an entry that names a generated type is refused.",
    ),
    (
        "unknown drops",
        "drops.rs opaque_destruct",
        "Generated files erase the fallback destructor, so every drop names an instance of its type. An external type without a model drops with pure () when drop_code finds no code in its drop, which the std drops and quiet_drop rules above decide. Its other drops, those of a trait object, of the hidden result of a declared function, of a type an unknown_drops entry names, of a Lean function (a closure) and of a futures Shared stay uninterpreted: Commonware.Std.unknown_drop, which no proof can unfold.",
    ),
    (
        "modelled destructors",
        "drops.rs guards_end_in_a_drop",
        "A callee whose body is generated runs or passes on the drop of every value it takes, and so does a call of GIVE_BACK. A std model drops a value it does not keep through core.marker.Destruct, so it may take a type with a drop model whose hand instance of Destruct, at default priority, is that model (the generated file states the equation and Lean checks it). The destructors that a std model runs at types its caller chooses are those its binders take ([core.marker.Destruct T], or a class of no Rust trait whose instances take one): the extractor reads them from the model (stubs.rs open_destructs) and binds each by name at every call, and #check_model_drops (Core/ExtractedGuard.lean) refuses a model that takes one from Lean's fallback instead. The futures of the tickets that hand models make own no cleanup, so the drop of a ticket runs nothing: any code may lose one, and a future owes no drop for it. Any other callee given a value that holds a type with a drop model is refused.",
    ),
    (
        "drops from rustc",
        "drops_gen.rs",
        "Every body runs, at each drop, at each suspension and on each unwind edge, what rustc's own drop elaboration runs there, one stack entry per destructor (Core/Drops.lean M.withDrops, M.onDrops; Core/Conc.lean M.cancel). Session 1 takes the elaboration from a clone of mir_promoted with its yield type cleared, run through rustc's analysis-to-runtime pass list. It checks every drop and flag of a body that is not a coroutine against the compiler's own query, and the drop path of every yield of a coroutine against the compiler's coroutine drop shim. The other drops of a coroutine rest on the clone: clearing the yield type is trusted to switch off only the coroutine transform, which runs after drop elaboration. A body whose elaborated MIR constant evaluation consumed is not checked (line U of the table). A value lent by &mut reaches the lender's drops through lent, one function per destructor, which replays the write-backs between the lender and the future: the value-passing translation of &mut is trusted there as everywhere. A function whose body is not generated takes lent like a generated one and promises nothing about it. A future not made by a coroutine of the crate (a hand-written future, a model of a dependency, a coroutine of another crate) takes no lent, and an await that needs one is a hard error. What the future of a dependency model runs when it is dropped is that model's.",
    ),
    (
        "drop glue",
        "emit_types.rs drop_chain, fields_kept, lent_destructor",
        "The destructor generated for a struct or an enum of this crate drops its fields in declaration order with one drop call each, one stack entry each (Core/Conc.lean M.dropParts), after the drop method of its Drop impl when it has one, as rustc's drop glue does: when a part panics the later parts still drop, and a panic that leaves one of them aborts. The parts drop the fields of the value the destructor was given, so a drop method that may change a field dropped after it (its MIR writes, borrows mutably or raw a field through self, or hands self on) is refused, unless it is the drop method of a struct that takes the drops of the fields as lent (sync_lent names it and unwind_edges selects it): then the parts drop the fields of the value the method returns, and where it panics the method runs their drops on self as it left it. Trusted: a field that a drop method reaches through a shared borrow changes only through interior mutability, which the model keeps in the world (cells.rs) or refuses.",
    ),
    (
        "panic messages",
        "lower.rs message_runs_code, never_unwinds, exact.rs fmt_model",
        "A function of core::panicking that rustc marks as never unwinding (rustc_nounwind) is refused: Rust aborts there. Every other one unwinds after the panic hook. A call of core::panicking whose message formats a value of a type other than an integer, bool, char, str or String, behind references, is the call of its hand model, which formats the message as std's panic handler does before the unwind, then panics. A call whose model the hand models lack is a hard error. The types are read from the constructors of fmt::rt::Argument that the message is built from, back through the assignments and calls of the body: a message that comes from anywhere else counts as formatting code. Trusted: std's Display and Debug of those types write the message only, end and never panic. An impl of a core::fmt trait of another crate that rustc selects for generated code and that no hand model has an instance of is refused where it is selected.",
    ),
    (
        "error payloads",
        "drops.rs error_payloads",
        "An io::Error or a dyn Error made outside the extraction (an OS error, std, a runtime backend) holds a payload whose drop releases memory only. Every value of a type argument of a call that generated code makes one with is checked as a payload.",
    ),
    (
        "sizes",
        "exact.rs sized_args",
        "A hand model that declares [Commonware.Std.MemSize X] reads the size of X's argument and nothing else of its layout, but for the models of a hashbrown table, which take the control bytes of the table to align to its group width. Every call binds X to the size rustc lays its argument out with, or, where a type parameter of a function decides that size, to a binder of the function that each of its callers binds the same way. A call is refused at an argument whose Lean type stands for Rust types of other sizes, and at the element of a hashbrown table aligned to more than 8 bytes.",
    ),
    (
        "capacity",
        "exact.rs capacity_reads",
        "A Vec held by value in a local is reachable only through that local and the locals it moves to whole, so after a Vec::capacity read of it followed only by shared borrows, its drop, such moves or the move into a parameter that takes the answer, no code reads that vector again: each vector gets one draw. Every other read is refused.",
    ),
    (
        "rules of a call",
        "exact.rs call_rules",
        "Every call that generated code makes of a hand model is a call statement of a generated body or a call through a function item that a generated body uses as a value, and the rules of a call (evidence, range_walk, value_region, check_call, check_closures, by_value_drops) run at both, at the types rustc gives them there, an impl Trait type at the type it hides. Where such a type is one the caller of the body chooses, each rule decides for every instantiation: it refuses, or accepts a bound of the body that states what it needs, which every caller of the body is then checked against at its call. A callable that a free function or an inherent method takes as a type parameter and hands to a model that drops it unrun is a need of the function: every call of it in the generated code must give a callable whose drop runs no code (discards.rs callable_needs), and a theorem about the function itself speaks of such callables. The hand model of a function takes the destructor of each type parameter whose value the function owns by its Rust signature, where that value's drop runs code: Rust drops it on every path that does not move it on, the unwind of a panic among them (discards.rs by_value_drops). The where clauses of every impl of this crate that rustc selects for generated code are checked by evidence where it is selected (cx.rs need_impl).",
    ),
    (
        "wrapped references",
        "borrows.rs keeps_refs",
        "The impls of Buf and BufMut of bytes at its adapters Limit, Chain and Take and at &mut T call the methods of the values they hold and never put another reference into a field. A value that wraps mutable references goes only to a callee that takes it as a type parameter whose bounds are these two traits or traits without items, and with these two only when it is built of those adapters around referents that implement the trait. Any other callee is refused. A wrapper used up by a call goes only to a model that returns it as it is at its drop (BytesMut::put, raw_bytes.rs uses_up_wrapped), and each place is read back from that value.",
    ),
    (
        "callables",
        "captures.rs fn_mut_params, root_lend_param, lend_param_of",
        "A callable with state that generated code makes is threaded (fnstate.rs) or refused. A root's parameter whose type is a type parameter bounded by FnMut or Fn is an FnSt over a state type and a destructor its caller picks, threaded through every call and dropped where Rust drops it. A generated caller passes it a closure that keeps a mutable borrow as that closure's FnSt, or a closure without state, whose type has no drop glue, as an FnSt over the state () that runs its lent around its call (Std/FnState.lean ofFn1, ofFn2), also to a root of another extracted crate (reqs.txt lend lines). Any other callable with hidden state that a root receives is called at most once per run and handed to nothing.",
    ),
    (
        "tickets",
        "peephole.rs ticket_sources",
        "Each tickets entry names a future that reads one reply the world stores. A call that is not generated and whose declared result holds tickets only through its type parameters hands back tickets its arguments hold, and builds none from a future through a bound of those parameters. Any other such call makes its tickets, and the futures of its arguments are checked.",
    ),
    (
        "ticket blocks",
        "peephole.rs reads_tickets_only",
        "Each call in the tables PURE_IN_TICKETS and RELAYS below computes its result from its arguments and touches no cell, lock, atomic or oracle.",
    ),
    (
        "erase",
        "erase.rs",
        "Code an erase entry names changes no modelled state. Every argument of an erased call is checked by the gate, unless an erase_params entry names the callee. Code of an erased macro that runs either way is checked to have no effect. Code that runs only when its event is enabled runs under an oracle answer in a function under events, is skipped for the reason of its entry in a function under quiet_events, and is refused elsewhere when it has an effect.",
    ),
    (
        "formatting",
        "erase.rs format_builder",
        "The items of core::fmt::rt and the constructors of fmt::Arguments only store references.",
    ),
    (
        "unwinding",
        "DESIGN.md 4.5",
        "In the bodies that the targets key unwind_edges selects, a panic runs the drops on the unwind edge of the call, assert or drop that panicked, the leaves of rustc's elaborated cleanup chain, then leaves the frame (Core/Unwind.lean M.unwinding, drops_gen.rs). A drop there that panics aborts. Every other body ends at the panic without those drops: crash safety of a run that panics there is stated up to the panic. Trusted: an awaited future owes nothing on the unwind edge of its own poll when it is a coroutine (a coroutine that panicked owes nothing) or its await model is on AWAIT_HANDS_BACK below; a future that a type parameter stands for is trusted to be such a future, which a data type whose generated poll panics with the future as it left it is not; any other awaited future whose drop runs code is refused at an unwind edge, also behind an impl Future whose hidden type it is; the future of a trait method declared with impl Future, at a type the code does not know, is a computation (Future T) and owes what the future of each impl owes, so every impl that rustc knows where it is written, and the provided body, gives a coroutine, a forward to such a method or a type whose drop runs no code, else the type, the await or the instance of the impl is refused, located (drops_gen.rs rpitit_owes_nothing); a dependency model that panics drops what it owns only where its model says so. A callee that borrows values by &mut and was lent its caller's drops runs them after its own at each of its unwind edges, on the values as it left them (with what a cleanup block moved into a part of them first), and the caller's edge at that await or call runs nothing more: a future made by a coroutine of this crate, and a generated function of this crate whose body unwind_edges selects, that the targets key sync_lent names, whose result is no future and keeps no borrow (drops_gen.rs takes_sync_lent), also as the impl rustc chose for a trait method. Refused, located: a drop on an unwind edge of a value the panicking call writes back (&mut), unless the callee takes the drops so or is a function of UNWIND_UNCHANGED below, and of a place a cleanup block refilled with a value the table does not name. At a drop and replace whose drop panicked, the later drops of the chain drop the owner with the new value, moved in where the borrows pass resolved the dropped place on the paths that reach the drop (drops_gen.rs refill_target, local_refills). Refused, located: such a refill through a reference that neither the table nor the borrows pass resolves to one place, unless a parameter or capture holds it (drops_gen.rs refill_known). Not modelled: catch_unwind.",
    ),
    (
        "instances by name",
        "overlap.rs, destructs.rs, guard.rs",
        "Every instance argument of a Rust trait in generated code is named by the extractor: the instance generated for the impl rustc chose, the hand model of a row of NAMED for it, the term of a row of BUILTIN, the binder of the definition where rustc resolved the goal from a where clause, the clause below an impl of FORWARD, or the destructor of the dropped type by its Rust type (destructs.rs). The build checks it: Lean's search sees no instance of a Rust class, of TypeEq or of the Lean classes Ord, DecidableEq and OfNat in a generated file but the bridges below, and no two visible instances of a class of the models meet one goal (Core/ExtractedGuard.lean). Trusted: each row of NAMED, FORWARD, BUILTIN and BRIDGES, and that each hand destructor models the drop glue of the types its head meets.",
    ),
    (
        "erasure",
        "types.rs",
        "A reference, a Box, a Pin over a reference or a Box, and an Arc or Rc that does not count (arcs.rs uncounted) are written as the value they point to: their Deref and DerefMut give that value and run no code. A Box frees its memory as the global allocator does, whose models allocate and free without running code. A Pin over another pointer (unpinned) and a type over another allocator (Cx::custom_allocator) are refused, and so are a parameter of the extracted crate that its bounds or their supertraits make an allocator (emit_fn.rs binder_list) and a crate that sets a #[global_allocator] (extract.rs run).",
    ),
    (
        "weak atomics",
        "weak.rs",
        "In a crate with the memory switch weak, each function with atomic accesses is listed under weak or under atomic_cells, and only the accesses of a function under weak are weak operations. The operations of core::sync::atomic are found by DefId: the free functions of the module of the diagnostic item Atomic and the methods of every impl whose self type is an Atomic, a trait method resolved to the impl item it runs. fence and each method of an integer or Bool atomic in the table of weak.rs is the operation of Core/WeakSync.lean of the same name, every other operation, an operation used as a function value and an atomic intrinsic are refused, and each ordering is the variant of core::sync::atomic::Ordering that the one assignment of the argument's local builds, by its index in the order core declares the variants (Relaxed, Release, Acquire, AcqRel, SeqCst), checked against their names. A SeqCst ordering is refused unless seqcst_sites lists the function.",
    ),
];

/// What names each instance argument of generated code (stats.rs), with the key of its count.
const KINDS: &[(&str, &str)] = &[
    (
        "byname",
        "(self := N), N the instance generated for the impl rustc chose",
    ),
    (
        "generated",
        "letI with the instance generated for the impl rustc chose",
    ),
    (
        "named",
        "letI with the hand model of a row of NAMED, the clone or the iterator of a reference, or the instance of a Lean future",
    ),
    (
        "stub",
        "letI with the stub generated for the impl rustc chose, which has no hand model: its methods are uninterpreted, and its binders are the impl's where clauses",
    ),
    (
        "destructor",
        "letI with the destructor of the dropped type, by its Rust type (destructs.rs)",
    ),
    (
        "builtin",
        "letI with the term of a row of BUILTIN for the builtin impl rustc chose, or the instance of a Lean future",
    ),
    (
        "silent",
        "letI with core.marker.Destruct.none: rustc gives the type no drop glue while a part it holds by reference has some",
    ),
    (
        "binder",
        "the binder of the definition: rustc resolved the goal from a where clause",
    ),
    (
        "forward",
        "an impl of FORWARD: the clause below it, whose Lean goal is the same, is named in its place",
    ),
    (
        "bridge",
        "a bridge of guard.rs: the class of a bound, from the instance of the impl rustc chose, which is named",
    ),
    ("unasked", "no Lean instance above it takes it (cx.rs asks)"),
    (
        "undeclared",
        "nothing declares a class or type of the goal: no Lean code asks for it",
    ),
    (
        "none",
        "no Lean instance exists at the goal: no Lean code can ask for it",
    ),
];

/// The count of a key in the counts file of an extraction (stats.rs), summed over its crates.
fn count(stats: &str, key: &str) -> u64 {
    stats
        .lines()
        .filter_map(|l| {
            l.split('\t')
                .collect::<Vec<_>>()
                .get(1..3)
                .map(|kv| (kv[0], kv[1]))
        })
        .filter(|(k, _)| *k == key)
        .filter_map(|(_, n)| n.parse::<u64>().ok())
        .sum()
}

/// The line of the page that says how many instance arguments of Rust classes generated code
/// leaves to Lean's search. The guard (Core/ExtractedGuard.lean) is what makes the number 0:
/// with it on, the build fails at each such argument. With it off nothing counts them, so the
/// line gives no number.
fn search_line(guard_on: bool, files: u64, holes: u64) -> String {
    if guard_on {
        format!(
            "\nLeft to Lean's search: 0 instance arguments of Rust classes, by the guard. Each of the {files} generated files of this extraction hides from Lean's search every instance of a Rust class, of TypeEq and of the Lean classes Ord, DecidableEq and OfNat except the bridges below (Core/ExtractedGuard.lean), so an instance argument of one that no letI, binder of the definition or bridge gives fails the build at its line. Goals the extractor could not name (a part Lean infers from a body): {holes}, each of which would fail the build. Lean's search still fills the instance arguments of the classes in the table below, which the guard does not hide, and of no other: the last line of each generated file fails when a declaration takes an instance of a class of data that is neither guarded nor in the table (Core/ExtractedGuard.lean checkOpen). The instances of a class of propositions carry no data.\n"
        )
    } else {
        format!(
            "\nLeft to Lean's search: not counted. The guard that fails the build at each instance argument of a Rust class that generated code leaves to Lean's search (Core/ExtractedGuard.lean) is off in this extraction, so nothing bounds their number. Goals the extractor could not name (a part Lean infers from a body): {holes}. Lean's search also fills the instance arguments of the classes in the table below.\n"
        )
    }
}

/// The page for the targets file text and the counts of the extraction it belongs to.
pub fn page(targets: &str, stats: &str) -> Result<String, String> {
    let mut out = String::new();
    let cell = |s: &str| s.replace('|', "/");
    out.push_str("# What the extractor trusts\n\n");
    out.push_str("Generated by verification/extractor/extract.sh from the tables of the extractor and from\n");
    out.push_str(
        "verification/targets.toml. Do not edit. check.sh fails when this page is stale.\n\n",
    );
    out.push_str("## Rules\n\nEach rule with the one sentence a reviewer must trust. The rest of each rule is checked.\n\n");
    out.push_str("| rule | where | what is trusted |\n| --- | --- | --- |\n");
    for (rule, file, sentence) in RULES {
        let _ = writeln!(out, "| {rule} | {file} | {} |", cell(sentence));
    }
    out.push_str("\n## Instance arguments by what names them (stats.rs)\n\nEvery instance argument of a Rust trait in generated code, with its count in this extraction and\nthe count of those whose goal holds a type Lean writes as its content (erased).\n\n| kind | count | erased | named by |\n| --- | --- | --- | --- |\n");
    let kind = |k: &str| {
        (
            count(stats, &format!("inst.{k}")),
            count(stats, &format!("inst.{k}.erased"))
                + count(stats, &format!("inst.{k}.erased_self")),
        )
    };
    for (key, why) in KINDS {
        let (all, erased) = kind(key);
        let _ = writeln!(
            out,
            "| {key} | {} | {erased} | {} |",
            all + erased,
            cell(why)
        );
    }
    let (hole, hole_erased) = kind("hole");
    out.push_str(&search_line(
        crate::guard::ON,
        count(stats, crate::guard::FILES),
        hole + hole_erased,
    ));
    out.push_str("\n| class outside the guard | what an instance of it decides |\n| --- | --- |\n");
    for (class, why) in crate::guard::MODEL_CLASSES
        .iter()
        .chain(crate::guard::OPEN_CLASSES)
    {
        let _ = writeln!(out, "| {class} | {} |", cell(why));
    }
    out.push_str("\n### FORWARD (overlap.rs)\n\n| trait | impl at | count | std source |\n| --- | --- | --- | --- |\n");
    for (t, at, why) in crate::overlap::FORWARD {
        let _ = writeln!(
            out,
            "| {t} | {} | {} | {} |",
            cell(at),
            count(stats, &format!("forward {t} | {at}")),
            cell(why)
        );
    }
    out.push_str("\n### NAMED (overlap.rs)\n\n| trait | impl at | Lean instances | count | why it is named |\n| --- | --- | --- | --- | --- |\n");
    for (t, at, names, why) in crate::overlap::NAMED {
        let uses = names
            .iter()
            .map(|n| count(stats, &crate::overlap::named_key(t, at, n)).to_string())
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(
            out,
            "| {t} | {} | {} | {uses} | {} |",
            cell(at),
            names.join(" "),
            cell(why.trim_start_matches("helper: "))
        );
    }
    out.push_str("\n### BRIDGES (guard.rs)\n\nHand instances that Lean's search may use in generated code: each gives, at another class, an instance that the code names. Core/ExtractedGuard.lean checks that each takes instances of Rust classes (or TypeEq) only. A generated instance tagged extracted_bridge (the class of a bound from the class, Read.Cfg_Unit.toClass) is checked the same way where the tag is set.\n\n| instance | why it cannot pick an impl rustc did not choose |\n| --- | --- |\n");
    for (name, why) in crate::guard::BRIDGES {
        let _ = writeln!(out, "| {name} | {} |", cell(why));
    }
    out.push_str("\n### BUILTIN (builtin.rs)\n\n| trait | builtin impl for | Lean term | why it is named |\n| --- | --- | --- | --- |\n");
    for (t, at, name, why) in crate::builtin::BUILTIN {
        let _ = writeln!(
            out,
            "| {t} | {} | {name} | {} |",
            cell(at),
            cell(why.trim_start_matches("helper: "))
        );
    }
    out.push_str("\n## STD_QUIET (drops.rs)\n\n| type | its destructor |\n| --- | --- |\n");
    for (p, why) in crate::drops::STD_QUIET {
        let _ = writeln!(out, "| {p} | {} |", cell(why));
    }
    out.push_str("\n## UNWIND_UNCHANGED (drops_gen.rs)\n\nFunctions of dependencies that change no argument they borrow by &mut before they can panic: at their unwind edge the caller's drops get the value from before the call, which is the value the model has.\n\n| function | the source that shows it |\n| --- | --- |\n");
    for (p, why) in crate::drops_gen::UNWIND_UNCHANGED {
        let _ = writeln!(out, "| {p} | {} |", cell(why));
    }
    out.push_str("\n## OWNED_UNDROPPED (discards.rs)\n\nHand models of functions that own a value of a type parameter and take no destructor of it: by_value_drops accepts their calls. The list only shrinks: the change that gives a model the binder deletes its row.\n\n| model | parameter | why |\n| --- | --- | --- |\n");
    for (m, p, why) in crate::discards::OWNED_UNDROPPED {
        let _ = writeln!(out, "| {m} | {p} | {} |", cell(why));
    }
    out.push_str("\n## BUILT_UNDROPPED (discards.rs)\n\nHand models of functions whose result holds values of a type parameter that they make by code of their caller, and that take no destructor of it: built_drops accepts their calls, because no value they made is left to drop when that code panics.\n\n| model | parameter | why |\n| --- | --- | --- |\n");
    for (m, p, why) in crate::discards::BUILT_UNDROPPED {
        let _ = writeln!(out, "| {m} | {p} | {} |", cell(why));
    }
    out.push_str("\n## CALLS_ONCE (discards.rs)\n\nHand models that call their callable exactly once on every path, so they never drop it uncalled: check_closures accepts any callable at them.\n\n| model | why |\n| --- | --- |\n");
    for (m, why) in crate::discards::CALLS_ONCE {
        let _ = writeln!(out, "| {m} | {} |", cell(why));
    }
    out.push_str("\n## Thread locals (tls.rs)\n\nThe methods of LocalKey, RefCell, Ref and RefMut that Std/ThreadLocal.lean models. A call of any other method of these types, inherent or of a trait, is refused by name; the public ones of std are below.\n\nModelled: ");
    out.push_str(&crate::tls::MODELLED.join(", "));
    out.push_str("\n\n| refused | why |\n| --- | --- |\n");
    for (m, why) in crate::tls::REFUSED {
        let _ = writeln!(out, "| {m} | {} |", cell(why));
    }
    out.push_str("\n## AWAIT_HANDS_BACK (drops_gen.rs)\n\nAwait models of data types whose future owes nothing once its poll panicked: the unwind edge of the await leaves the future out. Any other await of a future whose drop runs code, other than of a computation in M, is refused at an unwind edge.\n\n| await model | the model that shows it |\n| --- | --- |\n");
    for (p, why) in crate::drops_gen::AWAIT_HANDS_BACK {
        let _ = writeln!(out, "| {p} | {} |", cell(why));
    }
    out.push_str("\n## LENT_METHODS (drops_gen.rs)\n\nTrait methods whose class field takes the drops of the caller's unwind edge as lent: a call of one whose edge drops a value the call borrows by &mut hands those drops to the method at any Self, and every instance runs them at each of its panics on the value as Rust has it there (an impl of the crate by its body, refused where its body cannot; a hand instance by its model).\n\n| trait method | the class and the rule of its instances |\n| --- | --- |\n");
    for (p, why) in crate::drops_gen::LENT_METHODS {
        let _ = writeln!(out, "| {p} | {} |", cell(why));
    }
    out.push_str("\n## Calls that hand back what their arguments hold, by lang item (peephole.rs)\n\n| lang item | why |\n| --- | --- |\n");
    for (p, why) in crate::peephole::GIVE_BACK {
        let _ = writeln!(out, "| {p} | {} |", cell(why));
    }
    out.push_str(
        "\n## Calls a ticket block may make (peephole.rs)\n\n| call | why |\n| --- | --- |\n",
    );
    for (p, why) in crate::peephole::PURE_IN_TICKETS {
        let _ = writeln!(out, "| {p} | {} |", cell(why));
    }
    for p in crate::peephole::RELAYS {
        let _ = writeln!(out, "| {p} | makes a ticket from tickets |");
    }
    for p in crate::peephole::JOINS {
        let _ = writeln!(out, "| {p} | a join of tickets is a ticket |");
    }
    for p in crate::peephole::BOXES {
        let _ = writeln!(
            out,
            "| {p} | boxes a ticket, which stays a ticket behind the trait object |"
        );
    }
    out.push_str(&crate::config_check::page(targets, stats)?);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::search_line;

    /// The page says 0 only when the guard is on: with it off the line gives no number, for
    /// any count of files and of goals the extractor could not name.
    #[test]
    fn search_line_is_zero_only_under_the_guard() {
        for files in [0, 1, 25] {
            for holes in [0, 3] {
                let off = search_line(false, files, holes);
                assert!(off.contains("Left to Lean's search: not counted."), "{off}");
                assert!(!off.contains("search: 0"), "{off}");
                let on = search_line(true, files, holes);
                assert!(
                    on.contains(
                        "Left to Lean's search: 0 instance arguments of Rust classes, by the guard."
                    ),
                    "{on}"
                );
                assert!(
                    on.contains(&format!("Each of the {files} generated files")),
                    "{on}"
                );
            }
        }
    }
}
