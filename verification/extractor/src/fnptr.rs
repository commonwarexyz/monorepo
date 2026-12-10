//! Function pointers as first-order codes (DESIGN.md 4.3).
//!
//! A lock keeps its value in a cell of the world, which holds first-order data only, so a fn
//! pointer is data: the name of the function it points to. Each fn pointer type, with its
//! regions erased, is a Lean inductive with one constructor per function or closure that the
//! crate makes into a pointer of that type, and a call matches on the code. The type is named
//! after its Rust text (type_ident), each constructor after the function's path, in guillemets
//! (shown as <..> below):
//!
//! ```text
//!  Rust                                  Lean
//!  type Insert = fn(&mut Cache, u64);    inductive k.FnPtr.fn_o_rmut_sCache_m_su64_c where
//!                                          | <Cache::cache> | <Cache::cache_expected>
//!  Cache::cache as Insert                k.FnPtr.fn_o_rmut_sCache_m_su64_c.<Cache::cache>
//!  (b.insert)(&mut c, 7)                 ((match b.insert with
//!                                           | .<Cache::cache> => k.Cache.cache
//!                                           | .<Cache::cache_expected> => k.Cache.cache_expected)
//!                                          : k.Cache -> U64 -> M (Unit x k.Cache)) c 7
//! ```
//!
//! Each arm is the Lean value the function has as a value (Emit::fn_item_value), so the caller
//! follows and queues every function the pointer may call. The code type has a Cell instance,
//! the index of its constructor, and no destructor (core.marker.Destruct.none, destructs.rs).
//!
//! The constructors are the ReifyFnPointer and ClosureFnPointer coercions of every body of the
//! crate, generated or not, from rustc's typeck results, which MIR building reads. The first
//! session writes them (write_table), so the extraction session types no other body. The list
//! is closed: a pointer is made by one of them, copied, or read from data the crate's own code
//! wrote. A caller outside the crate could hand in any function where an item rustc exports
//! names the type, so such an item is refused, and an item of another crate whose declared type
//! names a fn pointer is refused where it is used.
//!
//! Refused, each where it occurs: a fn pointer type that names a type parameter, is unsafe, has
//! another ABI or takes or returns code. A coercion at a type parameter of its body to a type
//! that may be a used one, since each instance is another function. An exported item that names
//! a used type. A call through a pointer inside a function it may call, since a fixed point is
//! written only for a function that calls itself by name. Comparing, hashing, ordering,
//! formatting a pointer or casting it to an integer has no model: rustc fixes no address for a
//! function.

use crate::{cx::Cx, emit::Emit, ir::Res};
use rustc_hir::{def::DefKind, def_id::DefId};
use rustc_middle::{
    mir::Operand,
    ty::{
        self, Ty, TyCtxt, TypeVisitableExt,
        adjustment::{Adjust, PointerCoercion},
        print::with_no_trimmed_paths,
    },
};
use rustc_span::Span;

/// What a coercion makes into a pointer: a function item at its generic arguments, or a closure
/// that captures nothing at the generic arguments of the function around it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Made<'tcx> {
    Item(DefId, ty::GenericArgs<'tcx>),
    Closure(DefId, ty::GenericArgs<'tcx>),
}

/// One coercion of a body of the crate, as the table of the first session gives it: the input
/// and output types of the pointer type it makes a value of, regions erased, and what it makes,
/// both None when the table could not write them, the number of inputs, whether it is written at
/// a type parameter of its body, and where it is.
#[derive(Clone)]
pub struct Coercion<'tcx> {
    parts: Option<Vec<Ty<'tcx>>>,
    made: Option<Made<'tcx>>,
    arity: usize,
    generic: bool,
    loc: String,
}

/// One constructor of a code type: its Lean name, what it makes as first written and as the
/// function rustc runs, and where it is first made.
#[derive(Clone)]
struct Ctor<'tcx> {
    name: String,
    made: Made<'tcx>,
    runs: Made<'tcx>,
    loc: String,
}

/// The code type of one key, made when generated code first names the type: its Lean name, its
/// constructors in order, and the Lean type of the function a code stands for.
pub struct Code<'tcx> {
    key: Ty<'tcx>,
    name: String,
    ctors: Vec<Ctor<'tcx>>,
    fn_ty: String,
}

/// The key of a fn pointer type: the type with every region erased, bound ones included, so the
/// types between which subtyping moves a value share one code type.
fn key<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Ty<'tcx> {
    let sig = tcx.instantiate_bound_regions_with_erased(ty.fn_sig(tcx));
    tcx.erase_and_anonymize_regions(Ty::new_fn_ptr(tcx, ty::Binder::dummy(sig)))
}

/// The function rustc runs for what a coercion makes, regions erased: a trait method at a
/// known type is the impl item, so two paths to one function are one constructor.
fn runs<'tcx>(tcx: TyCtxt<'tcx>, tenv: ty::TypingEnv<'tcx>, made: Made<'tcx>) -> Made<'tcx> {
    match made {
        Made::Item(def, args) => {
            let args = tcx.erase_and_anonymize_regions(args);
            match ty::Instance::try_resolve(tcx, tenv, def, args) {
                Ok(Some(i)) if matches!(i.def, ty::InstanceKind::Item(_)) => {
                    Made::Item(i.def_id(), tcx.erase_and_anonymize_regions(i.args))
                }
                _ => Made::Item(def, args),
            }
        }
        Made::Closure(def, args) => Made::Closure(def, tcx.erase_and_anonymize_regions(args)),
    }
}

/// The Lean constructor of a function: its Rust path with its generic arguments.
fn ctor_name<'tcx>(tcx: TyCtxt<'tcx>, runs: Made<'tcx>) -> String {
    let path = match runs {
        Made::Item(def, args) => with_no_trimmed_paths!(tcx.def_path_str_with_args(def, args)),
        Made::Closure(def, args) if args.is_empty() => {
            with_no_trimmed_paths!(tcx.def_path_str(def))
        }
        Made::Closure(def, args) => {
            format!(
                "{}::<{args:?}>",
                with_no_trimmed_paths!(tcx.def_path_str(def))
            )
        }
    };
    format!("\u{ab}{}\u{bb}", spaceless(path))
}

/// A Rust text without spaces, for a Lean name in guillemets: tools that read generated names
/// split on spaces. Two texts can meet only through a name that holds _ where Rust prints a
/// space, and code_type refuses two types or two functions with one name.
fn spaceless(text: String) -> String {
    text.replace(", ", ",")
        .replace(" -> ", "->")
        .replace("; ", ";")
        .replace(' ', "_")
}

/// The Lean name of a fn pointer type: its Rust text with each other character than a letter or
/// a digit written as an underscore and a letter, so that the readers of Lean type texts
/// (overlap.rs tokens) see one word, and two texts never give one name.
///
/// ```text
///  fn(u64) -> u64      fn_ou64_c_s_d_g_su64
///  _ ( ) , space & : [ ] < > - ;  other     __ _o _c _m _s _r _p _b _e _l _g _d _k  _x<hex>_
/// ```
fn type_ident(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let escape = match c {
            c if c.is_ascii_alphanumeric() => {
                out.push(c);
                continue;
            }
            '_' => "_",
            '(' => "o",
            ')' => "c",
            ',' => "m",
            ' ' => "s",
            '&' => "r",
            ':' => "p",
            '[' => "b",
            ']' => "e",
            '<' => "l",
            '>' => "g",
            '-' => "d",
            ';' => "k",
            c => {
                out.push_str(&format!("_x{:x}_", c as u32));
                continue;
            }
        };
        out.push('_');
        out.push_str(escape);
    }
    out
}

/// Writes DIR/<krate>.fnptr in the first session (drops_table.rs write), where typing every body
/// steals no MIR that the extraction reads: the ReifyFnPointer and ClosureFnPointer coercions of
/// every body, from rustc's typeck results, which MIR building reads. One line each, its parts
/// as xreqs.rs writes them, ? for a part the format cannot write:
///
/// ```text
///  I|K|?  <TAB> (i ITEM ARGS..) <TAB> (f INPUTS.. OUTPUT) <TAB> inputs <TAB> 0|1 <TAB> where
///  item or closure, what it makes, the pointer type, its arity, written at a type parameter
/// ```
pub fn write_table(tcx: TyCtxt<'_>, krate: &str, dir: &str) -> Result<(), String> {
    let mut table = String::new();
    for local in tcx.hir_body_owners() {
        let def = local.to_def_id();
        // A closure, an async body and an inline const share the typeck results of the function
        // around them. A constant of a type (an array length, a const argument) holds no
        // pointer, and rustc types it when it lowers the type.
        if tcx.typeck_root_def_id(def) != def
            || !matches!(
                tcx.def_kind(def),
                DefKind::Fn
                    | DefKind::AssocFn
                    | DefKind::Const { .. }
                    | DefKind::AssocConst { .. }
                    | DefKind::Static { .. }
            )
        {
            continue;
        }
        let results = tcx.typeck(local);
        for (id, adjs) in results.adjustments().items_in_stable_order() {
            let hir_id = rustc_hir::HirId {
                owner: results.hir_owner,
                local_id: id,
            };
            let mut source = results.node_type(hir_id);
            for a in adjs.iter() {
                let made = match (&a.kind, source.kind()) {
                    (Adjust::Pointer(PointerCoercion::ReifyFnPointer(_)), ty::FnDef(d, args)) => {
                        Some(("I", *d, args.skip_binder()))
                    }
                    (
                        Adjust::Pointer(PointerCoercion::ClosureFnPointer(_)),
                        ty::Closure(d, args),
                    ) => Some(("K", *d, tcx.mk_args(args.as_closure().parent_args()))),
                    _ => None,
                };
                let target = a.target;
                source = target;
                let Some((kind, d, args)) = made else {
                    continue;
                };
                // Only a safe pointer of the Rust ABI can be a type that generated code uses.
                let sig = tcx.instantiate_bound_regions_with_erased(target.fn_sig(tcx));
                if !sig.safety().is_safe()
                    || sig.abi() != rustc_abi::ExternAbi::Rust
                    || sig.c_variadic()
                {
                    continue;
                }
                let parts: Vec<Ty<'_>> = sig
                    .inputs_and_output
                    .iter()
                    .map(|t| tcx.erase_and_anonymize_regions(t))
                    .collect();
                let item = crate::xreqs::encode_item(tcx, d, tcx.erase_and_anonymize_regions(args));
                let types = crate::xreqs::encode_tys(tcx, &parts);
                let (kind, item, types) = match (item, types) {
                    (Some(i), Some(t)) => (kind, i, t),
                    _ => ("?", "?".to_string(), "?".to_string()),
                };
                let generic = u8::from(target.has_param() || args.has_param());
                let span = tcx.hir_span(hir_id);
                let dir_of = tcx
                    .sess
                    .opts
                    .working_dir
                    .local_path()
                    .map(|p| p.to_string_lossy().into_owned());
                let loc = crate::portable::portable(
                    &tcx.sess.source_map().span_to_diagnostic_string(span),
                    dir_of.as_deref(),
                );
                let arity = parts.len() - 1;
                table.push_str(&format!(
                    "{kind}\t{item}\t{types}\t{arity}\t{generic}\t{loc}\n"
                ));
            }
        }
    }
    let path = format!("{dir}/{krate}.fnptr");
    std::fs::write(&path, table).map_err(|e| format!("write {path}: {e}"))
}

/// The coercions of the crate, read once from the table of the first session (write_table).
fn coercions<'c, 'tcx>(cx: &'c Cx<'_, 'tcx>) -> Res<std::cell::Ref<'c, Vec<Coercion<'tcx>>>> {
    if cx.fn_coercions.borrow().is_none() {
        let tcx = cx.tcx;
        let krate = tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE);
        let Ok(dir) = std::env::var("COMMONWARE_DROPS2_GEN") else {
            return Err("the coercions to fn pointer types come from the first session (fnptr.rs write_table), and COMMONWARE_DROPS2_GEN names no table".into());
        };
        let path = format!("{dir}/{krate}.fnptr");
        let text = std::fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?;
        let mut found = Vec::new();
        for line in text.lines() {
            let cols: Vec<&str> = line.splitn(6, '\t').collect();
            let [kind, item, types, arity, generic, loc] = cols[..] else {
                return Err(format!("{path}: bad line {line}"));
            };
            let arity = arity
                .parse::<usize>()
                .map_err(|_| format!("{path}: bad line {line}"))?;
            let (made, parts) = match kind {
                "?" => (None, None),
                _ => {
                    let (d, args) = crate::xreqs::decode_item(tcx, item)?;
                    let made = if kind == "K" {
                        Made::Closure(d, args)
                    } else {
                        Made::Item(d, args)
                    };
                    (Some(made), Some(crate::xreqs::decode_tys(tcx, types)?))
                }
            };
            found.push(Coercion {
                parts,
                made,
                arity,
                generic: generic == "1",
                loc: loc.to_string(),
            });
        }
        *cx.fn_coercions.borrow_mut() = Some(found);
    }
    Ok(std::cell::Ref::map(cx.fn_coercions.borrow(), |c| {
        c.as_ref().expect("computed above")
    }))
}

/// True when the two types are one type at some instance of their type parameters.
fn may_unify<'tcx>(a: Ty<'tcx>, b: Ty<'tcx>) -> bool {
    let all = |x: &[Ty<'tcx>], y: &[Ty<'tcx>]| {
        x.len() == y.len() && x.iter().zip(y).all(|(p, q)| may_unify(*p, *q))
    };
    let types = |x: ty::GenericArgs<'tcx>| -> Vec<Ty<'tcx>> { x.types().collect() };
    match (a.kind(), b.kind()) {
        (ty::Param(_) | ty::Alias(..), _) | (_, ty::Param(_) | ty::Alias(..)) => true,
        (ty::Adt(x, xa), ty::Adt(y, ya)) => x.did() == y.did() && all(&types(*xa), &types(*ya)),
        (ty::Ref(_, x, m), ty::Ref(_, y, n)) | (ty::RawPtr(x, m), ty::RawPtr(y, n)) => {
            m == n && may_unify(*x, *y)
        }
        (ty::Slice(x), ty::Slice(y)) | (ty::Array(x, _), ty::Array(y, _)) => may_unify(*x, *y),
        (ty::Tuple(x), ty::Tuple(y)) => all(x, y),
        (ty::FnPtr(x, h), ty::FnPtr(y, g)) => {
            h == g
                && all(
                    x.skip_binder().inputs_and_output,
                    y.skip_binder().inputs_and_output,
                )
        }
        _ => a == b,
    }
}

/// Refuses an item that rustc exports and whose declared type names a fn pointer type that may
/// be the key: a caller outside the crate could make that pointer from any function.
fn exported_use<'tcx>(cx: &Cx<'_, 'tcx>, k: Ty<'tcx>) -> Res<()> {
    let tcx = cx.tcx;
    let eff = tcx.effective_visibilities(());
    let check = |what: &str, def: DefId, t: Ty<'tcx>| -> Res<()> {
        let named = t
            .walk()
            .filter_map(|a| a.as_type())
            .any(|p| matches!(p.kind(), ty::FnPtr(..)) && may_unify(key(tcx, p), k));
        if named {
            return cx.err(
                tcx.def_span(def),
                format!("the function pointer type {k}, which generated code uses, is part of the {what} {}, which rustc exports: a caller outside the crate could make it from any function, and its Lean type lists only the functions this crate makes into one", tcx.def_path_str(def)),
            );
        }
        Ok(())
    };
    for local in tcx.hir_crate_items(()).definitions() {
        if !eff.is_reachable(local) {
            continue;
        }
        let def = local.to_def_id();
        match tcx.def_kind(def) {
            DefKind::Fn | DefKind::AssocFn => {
                let sig = tcx.fn_sig(def).skip_binder().skip_binder();
                for t in sig.inputs_and_output.iter() {
                    check("signature of", def, t)?;
                }
            }
            DefKind::Const | DefKind::AssocConst { .. } | DefKind::Static { .. } => {
                let t = tcx.type_of(def).instantiate_identity().skip_normalization();
                check("type of", def, t)?;
            }
            DefKind::Struct | DefKind::Enum | DefKind::Union => {
                for f in tcx.adt_def(def).all_fields().filter(|f| f.vis.is_public()) {
                    let t = tcx
                        .type_of(f.did)
                        .instantiate_identity()
                        .skip_normalization();
                    check("field", f.did, t)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// The Lean name of the code type of the fn pointer type ty, made when generated code first
/// names the type.
pub fn code_type<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>, span: Span) -> Res<String> {
    let tcx = cx.tcx;
    let sig = tcx.instantiate_bound_regions_with_erased(ty.fn_sig(tcx));
    if ty.has_param() {
        return cx.err(span, format!("unsupported type {ty}: a function pointer type that names a type parameter, at which rustc makes one pointer type per instance"));
    }
    if !sig.safety().is_safe() || sig.abi() != rustc_abi::ExternAbi::Rust || sig.c_variadic() {
        return cx.err(
            span,
            format!("unsupported type {ty}: an unsafe function pointer, or one of another ABI"),
        );
    }
    let code = sig.inputs_and_output.iter().find_map(|t| {
        t.walk().filter_map(|a| a.as_type()).find(|p| {
            matches!(
                p.kind(),
                ty::Closure(..)
                    | ty::FnDef(..)
                    | ty::FnPtr(..)
                    | ty::Coroutine(..)
                    | ty::CoroutineClosure(..)
                    | ty::Dynamic(..)
            )
        })
    });
    if let Some(c) = code {
        return cx.err(
            span,
            format!("unsupported type {ty}: a function pointer that takes or returns code ({c})"),
        );
    }
    let k = key(tcx, ty);
    if let Some(c) = cx.fn_codes.borrow().iter().find(|c| c.key == k) {
        return Ok(c.name.clone());
    }
    let parts: Vec<Ty<'tcx>> = sig
        .inputs_and_output
        .iter()
        .map(|t| tcx.erase_and_anonymize_regions(t))
        .collect();
    let mut ctors: Vec<Ctor<'tcx>> = Vec::new();
    for c in coercions(cx)?.iter() {
        let (Some(p), Some(made)) = (&c.parts, c.made) else {
            if c.arity + 1 == parts.len() {
                return Err(format!(
                    "{}: a function or closure is made into a fn pointer here that the table of the first session could not write, and generated code uses the type {k} of as many inputs",
                    c.loc
                ));
            }
            continue;
        };
        let unify = p.len() == parts.len() && p.iter().zip(&parts).all(|(a, b)| may_unify(*a, *b));
        if c.generic && unify {
            return Err(format!(
                "{}: a function or closure is made into a fn pointer here at a type parameter of its body, and generated code uses the type {k}: each instance is another function, which the Lean type of the pointer cannot list",
                c.loc
            ));
        }
        if *p != parts {
            continue;
        }
        let r = runs(tcx, ty::TypingEnv::fully_monomorphized(), made);
        if ctors.iter().any(|d| d.runs == r) {
            continue;
        }
        let name = ctor_name(tcx, r);
        if ctors.iter().any(|d| d.name == name) {
            return Err(format!(
                "{}: two functions made into pointers of type {k} have the Lean name {name}",
                c.loc
            ));
        }
        ctors.push(Ctor {
            name,
            made,
            runs: r,
            loc: c.loc.clone(),
        });
    }
    ctors.sort_by(|a, b| a.name.cmp(&b.name));
    let fn_ty = cx.fn_ty(sig.inputs().to_vec(), sig.output(), span)?;
    let krate = tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE);
    let name = format!(
        "{krate}.FnPtr.{}",
        type_ident(&with_no_trimmed_paths!(k.to_string()))
    );
    if cx.fn_codes.borrow().iter().any(|c| c.name == name) {
        return cx.err(
            span,
            format!("unsupported type {ty}: its text gives no Lean name of its own"),
        );
    }
    cx.fn_codes.borrow_mut().push(Code {
        key: k,
        name: name.clone(),
        ctors,
        fn_ty,
    });
    Ok(name)
}

/// The code that a ReifyFnPointer or ClosureFnPointer cast of a generated body makes: the
/// constructor of its function, which the scan of the crate listed.
pub fn reify<'tcx>(
    e: &mut Emit<'_, '_, 'tcx>,
    from: Ty<'tcx>,
    to: Ty<'tcx>,
    span: Span,
) -> Res<String> {
    let cx = e.cx;
    let tcx = cx.tcx;
    let name = cx.ty_in(to, span)?;
    let made = match from.kind() {
        ty::FnDef(d, args) => {
            crate::exact::item_value(cx, e.body.def_id, *d, args.skip_binder(), span)?;
            Made::Item(*d, args.skip_binder())
        }
        ty::Closure(d, args) => Made::Closure(*d, tcx.mk_args(args.as_closure().parent_args())),
        _ => return cx.err(span, format!("unsupported cast from {from} to {to}")),
    };
    let r = runs(tcx, e.tenv, made);
    let k = key(tcx, to);
    let ctor = cx
        .fn_codes
        .borrow()
        .iter()
        .filter(|c| c.key == k)
        .flat_map(|c| c.ctors.iter())
        .find(|c| c.runs == r)
        .map(|c| c.name.clone());
    let Some(ctor) = ctor else {
        return cx.err(span, format!("{from} is made into a pointer of type {to} here, and the scan of the bodies of the crate did not find this coercion"));
    };
    Ok(format!("{name}.{ctor}"))
}

/// The function a code of the fn pointer type ty stands for, as a Lean term: a match on the
/// code whose arms are the Lean values of the functions its constructors name.
pub fn dispatch<'tcx>(
    e: &mut Emit<'_, '_, 'tcx>,
    ty: Ty<'tcx>,
    code: &str,
    span: Span,
) -> Res<String> {
    let cx = e.cx;
    cx.ty_in(ty, span)?;
    let k = key(cx.tcx, ty);
    let (ctors, fn_ty) = {
        let codes = cx.fn_codes.borrow();
        let c = codes.iter().find(|c| c.key == k).expect("made by ty_in");
        (c.ctors.clone(), c.fn_ty.clone())
    };
    if ctors.is_empty() {
        return Ok(format!("(nomatch {code} : {fn_ty})"));
    }
    let mut arms = String::new();
    for c in ctors {
        let (Made::Item(d, _) | Made::Closure(d, _)) = c.runs;
        if d == e.body.def_id {
            return cx.err(span, format!("a call through a pointer of type {ty} inside {}, which the pointer may call (made into one at {}): a fixed point is written only for a function that calls itself by name", cx.tcx.def_path_str(d), c.loc));
        }
        let value = match c.made {
            Made::Item(d, args) => e.fn_item_value(d, args, span),
            Made::Closure(d, args) => e.closure_value(d, args, span),
        };
        let value = value.map_err(|m| {
            format!(
                "{m} (a function that a pointer of type {ty} may call, made into one at {})",
                c.loc
            )
        })?;
        arms.push_str(&format!(" | .{} => {value}", c.name));
    }
    Ok(format!("((match {code} with{arms}) : {fn_ty})"))
}

/// A pointer given where the callee takes a callable type parameter: the function its code
/// stands for, which the callee calls like any function value.
pub fn embed_codes<'tcx>(
    e: &mut Emit<'_, '_, 'tcx>,
    def: DefId,
    args: &[Operand<'tcx>],
    argv: &mut [String],
    span: Span,
) -> Res<()> {
    let tcx = e.cx.tcx;
    let declared = tcx.fn_sig(def).skip_binder().skip_binder().inputs();
    for (i, a) in args.iter().enumerate() {
        let given = crate::types::peel(e.body.operand_ty(tcx, a));
        let (Some(d), true) = (declared.get(i), i < argv.len()) else {
            continue;
        };
        if matches!(given.kind(), ty::FnPtr(..))
            && crate::captures::callable_param(tcx, def, crate::types::peel(*d))
        {
            argv[i] = dispatch(e, given, &argv[i].clone(), span)?;
        }
    }
    Ok(())
}

/// Refuses a use of an item of another crate whose declared type names a fn pointer type: the
/// pointers it takes or gives are that crate's, whose Lean type lists that crate's functions
/// only, and a hand model cannot run a code of this crate.
pub fn foreign_use<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId, span: Span) -> Res<()> {
    let tcx = cx.tcx;
    if def.is_local() {
        return Ok(());
    }
    let tys: Vec<Ty<'tcx>> = match tcx.def_kind(def) {
        k if k.is_fn_like() => {
            let sig = tcx.fn_sig(def).skip_binder().skip_binder();
            sig.inputs_and_output.iter().collect()
        }
        DefKind::Const | DefKind::AssocConst { .. } | DefKind::Static { .. } => {
            vec![tcx.type_of(def).instantiate_identity().skip_normalization()]
        }
        _ => Vec::new(),
    };
    let named = tys
        .iter()
        .flat_map(|t| t.walk())
        .filter_map(|a| a.as_type())
        .find(|p| matches!(p.kind(), ty::FnPtr(..)));
    if let Some(p) = named {
        return cx.err(span, format!("{} of another crate names the function pointer type {p} in its declared type: its pointers are that crate's, and a pointer of this crate cannot reach the functions it may call", tcx.def_path_str(def)));
    }
    Ok(())
}

/// True when every function that a pointer of type ty may call has a generated body, so a call
/// through it is checked as a call of a generated function (drops.rs generated_callee).
pub fn all_generated<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> Res<bool> {
    if cx.ty_in(ty, rustc_span::DUMMY_SP).is_err() {
        return Ok(false);
    }
    let k = key(cx.tcx, ty);
    let codes = cx.fn_codes.borrow();
    let Some(c) = codes.iter().find(|c| c.key == k) else {
        return Ok(false);
    };
    for ctor in &c.ctors {
        let generated = match ctor.made {
            Made::Item(d, _) => cx.is_generated(d)?,
            Made::Closure(d, _) => d.is_local(),
        };
        if !generated {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Refuses an exported item that names a fn pointer type that generated code uses (exported_use),
/// once every body is translated: rustc's effective visibilities type the opaque results of the
/// crate, whose bodies would then lose the MIR that the extraction reads.
pub fn check_exported(cx: &Cx<'_, '_>) -> Res<()> {
    let keys: Vec<Ty<'_>> = cx.fn_codes.borrow().iter().map(|c| c.key).collect();
    for k in keys {
        exported_use(cx, k)?;
    }
    Ok(())
}

/// The code types of the crate as Lean text, for the start of the types: each inductive with its
/// Cell instance.
pub fn types_text(cx: &Cx<'_, '_>) -> String {
    let mut text = String::new();
    for c in cx.fn_codes.borrow().iter() {
        let ctors: String = c
            .ctors
            .iter()
            .map(|d| format!("\n  | {}", d.name))
            .collect();
        let rust = with_no_trimmed_paths!(c.key.to_string());
        text.push_str(&format!(
            "\n/-- The function pointers of type {rust} that the crate makes: one constructor per\nfunction or closure that it makes into one (extractor/src/fnptr.rs). -/\ninductive {} where{ctors}\n",
            c.name
        ));
        if c.ctors.is_empty() {
            text.push_str(&format!(
                "\ninstance : Commonware.Cell {} where\n  enc c := nomatch c\n  dec _ := none\n  dec_enc := by intro c; cases c\n",
                c.name
            ));
            continue;
        }
        let enc: String = c
            .ctors
            .iter()
            .enumerate()
            .map(|(i, d)| format!("\n    | .{} => Commonware.Val.ctor {i} []", d.name))
            .collect();
        let dec: String = c
            .ctors
            .iter()
            .enumerate()
            .map(|(i, d)| format!("\n    | some ({i}, []) => pure .{}", d.name))
            .collect();
        text.push_str(&format!(
            "\ninstance : Commonware.Cell {} where\n  enc{enc}\n  dec v :=\n    match Commonware.Val.unctor v with{dec}\n    | _ => none\n  dec_enc := by cell_dec_enc\n",
            c.name
        ));
    }
    text
}

/// The visibility.txt lines of the code types: internal, since each names functions of the
/// crate, which a statement over the exposed interface does not reach.
pub fn visibility_lines(cx: &Cx<'_, '_>) -> Vec<String> {
    cx.fn_codes
        .borrow()
        .iter()
        .map(|c| format!("type\t{}\tinternal\n", c.name))
        .collect()
}
