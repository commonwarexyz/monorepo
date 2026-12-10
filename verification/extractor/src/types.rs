//! Type translation (DESIGN.md section 4.3).

use crate::{
    cx::{Class, Cx},
    ir::Res,
};
use rustc_middle::ty::{self, GenericArgKind, GenericArgs, Ty};
use rustc_span::Span;

/// The Core name of an integer type.
pub fn int_name(ty: Ty<'_>) -> Option<String> {
    let s = match ty.kind() {
        ty::Int(i) => match i.name_str() {
            "isize" => "Isize".to_string(),
            n => n.to_uppercase(),
        },
        ty::Uint(u) => match u.name_str() {
            "usize" => "Usize".to_string(),
            n => n.to_uppercase(),
        },
        _ => return None,
    };
    Some(s)
}

/// The Lean name of a type parameter. An impl-Trait parameter has no source name, so it is
/// named by its index.
pub fn param_ident(name: &str, index: u32) -> String {
    if name.chars().all(|c| c.is_alphanumeric() || c == '_') {
        crate::names::ident(name)
    } else {
        format!("Impl{index}")
    }
}

/// The pointer P of Pin<P> when P is a reference or a Box, the pointers whose Deref and
/// DerefMut give the pointee and which Lean writes as the pointee. None for any other type,
/// and for a Pin over any other pointer: Rust reaches its pinned value through the Deref and
/// DerefMut of P, user code that the translation of a Pin as its pointer would skip.
///
/// ```text
///  Pin<&mut X>, Pin<&X>, Pin<Box<X>>     the pointer, whose Lean value is X
///  Pin<P>, P another pointer or a        None: the type is refused (Cx::ty_in), and no
///  type parameter                        rule looks through it
/// ```
pub fn unpinned<'tcx>(ty: Ty<'tcx>) -> Option<Ty<'tcx>> {
    let ty::Adt(adt, args) = ty.kind() else {
        return None;
    };
    if !adt.is_pin() {
        return None;
    }
    let p = args.type_at(0);
    (p.is_ref() || p.is_box()).then_some(p)
}

/// Removes references, Box and Pin layers. The Lean value of all of them is the pointee. A Pin
/// over another pointer stays (unpinned).
pub fn peel<'tcx>(ty: Ty<'tcx>) -> Ty<'tcx> {
    match ty.kind() {
        ty::Ref(_, inner, _) => peel(*inner),
        ty::Adt(adt, args) if adt.is_box() => peel(args.type_at(0)),
        _ => unpinned(ty).map_or(ty, peel),
    }
}

/// The content of a wrapper whose Lean value is its content: a reference, Box, Arc or Rc, and
/// a Pin over a reference or a Box (unpinned). None for any other type.
pub fn wrapper_content<'tcx>(tcx: ty::TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<Ty<'tcx>> {
    match ty.kind() {
        ty::Ref(_, inner, _) => Some(*inner),
        ty::Adt(adt, args) if adt.is_box() || is_shared_pointer(tcx, ty) => Some(args.type_at(0)),
        _ => unpinned(ty),
    }
}

/// The type parameters of def that its bounds make an allocator: a trait clause of the
/// elaborated parameter environment of def, which holds its parents' clauses and the
/// supertraits of every bound (T: MyAlloc with trait MyAlloc: Allocator), whose trait is named
/// Allocator (core's, hashbrown's, or any other). These are the allocator of Box<T, A>,
/// Vec<T, A>, Arc<T, A>, the std collections, and of a generic item over them.
pub fn allocator_params(tcx: ty::TyCtxt<'_>, def: rustc_hir::def_id::DefId) -> Vec<u32> {
    use ty::CallerBoundsIterator as _;
    let mut out = Vec::new();
    for t in tcx.param_env(def).caller_bounds().trait_clauses(tcx).iter() {
        let t = t.skip_binder();
        if let ty::Param(p) = t.self_ty().kind() {
            if tcx.item_name(t.def_id()).as_str() == "Allocator" && !out.contains(&p.index) {
                out.push(p.index);
            }
        }
    }
    out
}

/// True for Arc<T> and Rc<T>. A clone of one shares the value.
pub fn is_shared_pointer<'tcx>(tcx: ty::TyCtxt<'tcx>, ty: Ty<'tcx>) -> bool {
    let shared = [rustc_span::sym::Arc, rustc_span::sym::Rc];
    matches!(ty.kind(), ty::Adt(adt, _) if shared.iter().any(|s| tcx.is_diagnostic_item(*s, adt.did())))
}

/// True when a type holds a mutable reference below its top level, like Option<&mut T>.
pub fn carries_mut(t: Ty<'_>) -> bool {
    mut_pointee(t).is_none() && mut_refs(t) > 0
}

/// Set when raw memory is on: a `&mut UninitSlice` is then a value (DESIGN.md 4.7).
pub static RAW_VALUE_REFS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// True when a mutable reference to the type is a plain value: `bytes::buf::UninitSlice` with
/// raw memory on. Its Lean value is the region (a pointer and a length). Writes through it go
/// to memory, so nothing is written back when the borrow ends.
pub fn value_ref(inner: Ty<'_>) -> bool {
    if !RAW_VALUE_REFS.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    let ty::Adt(adt, _) = inner.kind() else {
        return false;
    };
    ty::tls::with(|tcx| {
        crate::names::path(tcx, adt.did())
            .is_ok_and(|p| crate::names::rust_path(&p) == UNINIT_SLICE)
    })
}

/// The Rust path of bytes::buf::UninitSlice.
pub const UNINIT_SLICE: &str = "bytes::buf::uninit_slice::UninitSlice";

/// The structs whose Lean definitions the extraction generates (carried_fields): of this crate,
/// those that no opaque or erase pattern names, and of another crate, the data types that it
/// generated, by Lean name. Set once per crate by extract.rs.
pub struct CarrierScope {
    pub opaque: Vec<String>,
    pub erase: Vec<String>,
    pub imported: std::collections::BTreeSet<String>,
}

pub static CARRIER_SCOPE: std::sync::OnceLock<CarrierScope> = std::sync::OnceLock::new();

/// Number of mutable reference types inside a type. Each occurrence counts, so this walks
/// the structure itself: the type walker of rustc visits equal types once.
pub fn mut_refs(t: Ty<'_>) -> usize {
    match t.kind() {
        ty::Ref(_, inner, m) => usize::from(m.is_mut() && !value_ref(*inner)) + mut_refs(*inner),
        ty::Slice(inner) | ty::Array(inner, _) => mut_refs(*inner),
        ty::Tuple(parts) => parts.iter().map(mut_refs).sum(),
        ty::Adt(adt, args) => {
            let own: usize = args.iter().filter_map(|a| a.as_type()).map(mut_refs).sum();
            own + carried_fields(*adt)
        }
        _ => 0,
    }
}

/// The referent of the mutable reference that a carrier of one holds (mut_refs): in the
/// structure of the type, in rustc's walk order, or in a field of a struct that carries it.
pub fn mut_referent<'tcx>(tcx: ty::TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<Ty<'tcx>> {
    match ty.kind() {
        ty::Ref(_, inner, m) if m.is_mut() && !value_ref(*inner) => Some(*inner),
        ty::Ref(_, inner, _) | ty::Slice(inner) | ty::Array(inner, _) => mut_referent(tcx, *inner),
        ty::Tuple(parts) => parts.iter().find_map(|p| mut_referent(tcx, p)),
        ty::Adt(adt, args) => args.types().find_map(|t| mut_referent(tcx, t)).or_else(|| {
            if carried_fields(*adt) == 0 {
                return None;
            }
            adt.all_fields().find_map(|f| {
                mut_pointee(
                    tcx.type_of(f.did)
                        .instantiate(tcx, args)
                        .skip_normalization(),
                )
            })
        }),
        _ => None,
    }
}

/// The mutable references that the fields of a generated struct hold: one per field declared as
/// a mutable reference, which the Lean structure writes as its referent (emit_types.rs). A field
/// of a type parameter counts through the type arguments. A struct that a hand model or a
/// declaration stands for keeps the borrow as a handle (borrows.rs).
fn carried_fields(adt: ty::AdtDef<'_>) -> usize {
    if !adt.is_struct() || adt.is_phantom_data() {
        return 0;
    }
    let Some(scope) = CARRIER_SCOPE.get() else {
        return 0;
    };
    ty::tls::with(|tcx| {
        let Ok(parts) = crate::names::path(tcx, adt.did()) else {
            return 0;
        };
        let generated = if adt.did().is_local() {
            let path = crate::names::rust_path(&parts);
            !crate::config::any_glob(&scope.opaque, &path)
                && !crate::config::any_glob(&scope.erase, &path)
        } else {
            scope.imported.contains(&crate::names::lean_path(&parts))
        };
        if !generated {
            return 0;
        }
        adt.all_fields()
            .map(|f| {
                let t = tcx
                    .type_of(f.did)
                    .instantiate_identity()
                    .skip_normalization();
                usize::from(mut_pointee(t).is_some())
            })
            .sum()
    })
}

/// A right-nested product type, or the single part.
pub fn product(parts: Vec<String>) -> String {
    if parts.len() == 1 {
        parts[0].clone()
    } else {
        format!("({})", parts.join(" \u{d7} "))
    }
}

/// The pointee when ty is a mutable reference, possibly pinned.
pub fn mut_pointee<'tcx>(ty: Ty<'tcx>) -> Option<Ty<'tcx>> {
    match ty.kind() {
        ty::Ref(_, inner, m) if m.is_mut() && !value_ref(*inner) => Some(*inner),
        ty::Adt(adt, args) if adt.is_pin() => mut_pointee(args.type_at(0)),
        _ => None,
    }
}

impl<'a, 'tcx> Cx<'a, 'tcx> {
    /// The Lean type of a value of type ty. A mutable reference below the top level is an
    /// error, because only a top-level one has a place to write back to.
    pub fn ty(&self, ty: Ty<'tcx>, span: Span) -> Res<String> {
        match mut_pointee(ty) {
            Some(inner) => self.ty_in(inner, span),
            None => self.ty_in(ty, span),
        }
    }

    /// Generic arguments as Lean type arguments. Lifetimes are dropped.
    pub fn args(&self, args: GenericArgs<'tcx>, span: Span) -> Res<Vec<String>> {
        let mut out = Vec::new();
        for a in args.iter() {
            match a.kind() {
                GenericArgKind::Lifetime(_) => {}
                GenericArgKind::Type(t) => out.push(self.ty_in(t, span)?),
                GenericArgKind::Const(c) => out.push(self.const_arg(c, span)?),
            }
        }
        Ok(out)
    }

    /// A const generic argument as a Lean term.
    pub fn const_arg(&self, c: ty::Const<'tcx>, span: Span) -> Res<String> {
        match c.kind() {
            ty::ConstKind::Param(p) => Ok(crate::names::ident(p.name.as_str())),
            ty::ConstKind::Value(v) if v.ty.is_bool() => {
                match v.try_to_leaf().map(|l| l.try_to_bool()) {
                    Some(Ok(b)) => Ok(b.to_string()),
                    _ => self.ty_err(span, format!("unsupported const argument {c}")),
                }
            }
            ty::ConstKind::Value(v) => match (int_name(v.ty), v.try_to_leaf()) {
                (Some(name), Some(leaf)) => {
                    let size = leaf.size();
                    let n = if v.ty.is_signed() {
                        leaf.to_int(size).to_string()
                    } else {
                        leaf.to_uint(size).to_string()
                    };
                    Ok(format!("({n} : {name})"))
                }
                _ => self.ty_err(span, format!("unsupported const argument {c}")),
            },
            _ => self.ty_err(span, format!("const argument {c} is not evaluated")),
        }
    }

    fn app(&self, head: String, args: Vec<String>) -> String {
        if args.is_empty() {
            head
        } else {
            format!("({head} {})", args.join(" "))
        }
    }
}

impl<'a, 'tcx> Cx<'a, 'tcx> {
    /// The data types that lead from ty to the first cell inside it, outermost first. A cell
    /// is a value that can change behind a shared reference. A copy of such a value, which
    /// is what a shared reference or a clone of an Arc is in Lean, would not see later
    /// changes.
    ///
    /// Fields are followed through data types, tuples, arrays and the wrappers that
    /// translate to their content. A type that is erased or listed under cells is accounted
    /// for. A type parameter is checked where it gets its argument. State that is shared
    /// through a raw pointer is not seen.
    pub fn cell_in(&self, ty: Ty<'tcx>, depth: usize) -> Option<String> {
        const CELL: &str = "core::cell::UnsafeCell";
        let tcx = self.tcx;
        if depth > 16 {
            return None;
        }
        if let Some(done) = self.cell_memo.borrow().get(&ty) {
            return done.clone();
        }
        // A type that contains itself is settled by its other fields.
        self.cell_memo.borrow_mut().insert(ty, None);
        let first = |tys: Vec<Ty<'tcx>>| tys.into_iter().find_map(|t| self.cell_in(t, depth + 1));
        let found = match ty.kind() {
            ty::Adt(adt, _) if adt.is_unsafe_cell() => Some(CELL.to_string()),
            ty::Adt(..) if wrapper_content(tcx, ty).is_some() => {
                self.cell_in(wrapper_content(tcx, ty).expect("checked"), depth + 1)
            }
            ty::Adt(adt, args) => {
                let path = crate::names::path(tcx, adt.did())
                    .map(|p| crate::names::rust_path(&p))
                    .unwrap_or_else(|_| tcx.def_path_str(adt.did()));
                let listed = crate::config::any_glob(&self.cfg.cells, &path)
                    || crate::config::any_glob(&self.cfg.erase, &path)
                    || crate::config::any_glob(&self.cfg.value_cells, &path);
                // Over raw memory a Bytes is plain data whose count is a cell of the world
                // (Std/BytesRaw.lean), so its clones share that state instead of copying it.
                let raw_bytes = self.cfg.raw_bytes() && path == "bytes::bytes::Bytes";
                if raw_bytes || listed || adt.is_phantom_data() {
                    if listed && !self.borrow_log.borrow().iter().any(|l| l.ends_with(&path)) {
                        self.borrow_log.borrow_mut().push(format!(
                            "7 a type listed under cells or erase is named\t\t{path}"
                        ));
                    }
                    None
                } else {
                    let fields = adt.all_fields().map(|f| {
                        tcx.type_of(f.did)
                            .instantiate(tcx, *args)
                            .skip_normalization()
                    });
                    first(fields.collect()).map(|inner| {
                        if inner == CELL {
                            path
                        } else {
                            format!("{path} > {inner}")
                        }
                    })
                }
            }
            ty::Tuple(parts) => first(parts.iter().collect()),
            ty::Array(elem, _) | ty::Slice(elem) => self.cell_in(*elem, depth + 1),
            ty::Ref(_, inner, _) => self.cell_in(*inner, depth + 1),
            ty::Closure(_, args) => first(args.as_closure().upvar_tys().to_vec()),
            _ => None,
        };
        self.cell_memo.borrow_mut().insert(ty, found.clone());
        found
    }

    /// Why a type over an allocator other than the global one has no Lean type, None for any
    /// other type. Lean writes Box<T, A> as T, Vec<T, A> as Array T and so on for every A, and
    /// the models allocate and free as the global allocator does, without running code. Rust
    /// runs the allocate and deallocate of A at each allocation and free, code the translation
    /// would skip. A type parameter A is the allocator of a generic std definition, whose every
    /// use is checked here at its own type: a local item cannot take one (emit_fn.rs
    /// binder_list).
    ///
    /// ```text
    ///  Box<T>, Vec<T, Global>, a std impl over A            translated
    ///  Box<T, MyAlloc>, Vec<T, <X as Tr>::A>                refused here
    ///  fn f<A: Allocator>(b: Box<T, A>) of this crate       refused at its parameters
    /// ```
    pub fn custom_allocator(&self, ty: Ty<'tcx>) -> Option<String> {
        let ty::Adt(adt, args) = ty.kind() else {
            return None;
        };
        if args.len() < 2 {
            return None;
        }
        for i in allocator_params(self.tcx, adt.did()) {
            let a = args.type_at(i as usize);
            let global = match a.kind() {
                ty::Param(_) => true,
                ty::Adt(g, _) => matches!(
                    crate::raw_rows::path(self, g.did()).as_str(),
                    "alloc::alloc::Global" | "hashbrown::alloc::inner::Global"
                ),
                _ => false,
            };
            if !global {
                return Some(format!(
                    "{ty}: a type over the allocator {a}, not the global one. Lean writes it as over the global allocator, whose models allocate and free without running code, so the allocate and deallocate of {a}, which Rust runs, would be skipped"
                ));
            }
        }
        None
    }

    /// Translates a type in any position below the top level.
    pub fn ty_in(&self, ty: Ty<'tcx>, span: Span) -> Res<String> {
        let tcx = self.tcx;
        if let Some(n) = int_name(ty) {
            return Ok(n);
        }
        if let Some(why) = self.custom_allocator(ty) {
            return self.ty_err(span, why);
        }
        if let Some(t) = crate::raw_rows::ty_in(self, ty, span) {
            return t;
        }
        match ty.kind() {
            ty::Bool => Ok("Bool".into()),
            ty::Str => Ok("String".into()),
            ty::Never => Ok("Empty".into()),
            ty::Param(_) if self.future_output(ty).is_some() => Ok(format!(
                "(Future {})",
                self.ty_in(self.future_output(ty).expect("checked"), span)?
            )),
            // A callable type parameter carries its destructor, which its caller gives
            // (fnstate.rs callables without state), unless its callers give only callables
            // whose drop runs no code: then it is the function (discards.rs plain_callables).
            ty::Param(p) if self.fn_param(ty).is_some() => {
                let (inputs, output) = self.fn_param(ty).expect("checked");
                let f = self.fn_ty(inputs, output, span)?;
                if crate::discards::plain_callable(self, p.index) {
                    return Ok(f);
                }
                Ok(crate::fnstate::callable_ty(&f))
            }
            ty::Param(p) => Ok(param_ident(p.name.as_str(), p.index)),
            ty::Tuple(ts) if ts.is_empty() => Ok("Unit".into()),
            ty::Tuple(ts) => {
                let parts: Res<Vec<String>> = ts.iter().map(|t| self.ty_in(t, span)).collect();
                Ok(format!("({})", parts?.join(" \u{d7} ")))
            }
            ty::Array(t, _) | ty::Slice(t) => Ok(format!("(Array {})", self.ty_in(*t, span)?)),
            ty::Ref(_, inner, m) if m.is_mut() && (self.carrier.get() || value_ref(*inner)) => {
                self.ty_in(*inner, span)
            }
            ty::Ref(_, _, m) if m.is_mut() => {
                self.ty_err(span, format!("mutable reference inside a value: {ty}"))
            }
            // A shared reference to a mutable reference only reads the referent, which nothing
            // writes while it lives: it is the referent's value, as for any shared reference.
            ty::Ref(_, inner, _) if matches!(inner.kind(), ty::Ref(_, _, m) if m.is_mut()) => {
                let ty::Ref(_, referent, _) = inner.kind() else {
                    unreachable!("checked")
                };
                self.ty_in(*referent, span)
            }
            // The same holds for a shared reference to a value that holds mutable references, such
            // as a writer around references (DESIGN.md 4.4): it reads each referent where it is.
            ty::Ref(_, inner, m) if !m.is_mut() && crate::types::mut_refs(*inner) > 0 => {
                let was = self.carrier.replace(true);
                let t = self.ty_in(*inner, span);
                self.carrier.set(was);
                t
            }
            ty::Ref(_, inner, _) => self.ty_in(*inner, span),
            ty::Adt(adt, args) => {
                let path = crate::names::rust_path(&crate::names::path(tcx, adt.did())?);
                if adt.is_box() {
                    return self.ty(args.type_at(0), span);
                }
                if adt.is_pin() {
                    return match unpinned(ty) {
                        Some(p) => self.ty(p, span),
                        None => self.ty_err(span, format!("{ty}: a Pin over a pointer that is not a reference or a Box. Rust reaches the pinned value through the Deref and DerefMut of that pointer, code that Lean's Pin, the pointer itself, would skip")),
                    };
                }
                if let Some(t) = crate::arcs::ty_in(self, ty, span) {
                    return t;
                }
                let shared = [rustc_span::sym::Arc, rustc_span::sym::Rc];
                if shared.iter().any(|s| tcx.is_diagnostic_item(*s, adt.did())) {
                    if let Some(why) = crate::arcs::uncounted(self, args.type_at(0))? {
                        return self.ty_err(span, why);
                    }
                    return self.ty_in(args.type_at(0), span);
                }
                match path.as_str() {
                    "core::option::Option" => {
                        return Ok(format!("(Option {})", self.ty_in(args.type_at(0), span)?));
                    }
                    "core::future::ResumeTy" | "core::task::wake::Context" => {
                        return Ok("Commonware.Erased".into());
                    }
                    _ => {}
                }
                let class = self.class(adt.did())?;
                if class == Class::Erased {
                    return Ok("Commonware.Erased".into());
                }
                // The definition is checked with its own parameters left open. An argument
                // is checked where it is translated.
                let own = tcx
                    .type_of(adt.did())
                    .instantiate_identity()
                    .skip_normalization();
                if let Some(chain) = self.cell_in(own, 0) {
                    return self.ty_err(span, format!("type {path} has state that can change behind a shared reference ({chain}): list a type of this chain under cells when its Lean model does not copy that state"));
                }
                for f in adt.all_fields() {
                    crate::arcs::boundary(
                        self,
                        adt.did(),
                        tcx.type_of(f.did)
                            .instantiate_identity()
                            .skip_normalization(),
                        *args,
                        span,
                    )?;
                }
                let name = self.lean_name(adt.did())?;
                let imported = self.is_imported_type(adt.did())?;
                if class == Class::Extract || imported {
                    if !imported {
                        self.want_adt(adt.did());
                    }
                    // Naming the type asks for the instances its definition needs.
                    for tr in self.adt_reqs(adt.did())? {
                        let tr = ty::EarlyBinder::bind(tcx, tr)
                            .instantiate(tcx, *args)
                            .skip_normalization();
                        self.proj_reqs.borrow_mut().push(tr);
                    }
                } else {
                    self.external(&name, format!("type {}", tcx.def_path_str(adt.did())));
                    if !self.ext_adts.borrow().contains(&adt.did()) {
                        self.ext_adts.borrow_mut().push(adt.did());
                    }
                }
                // PhantomData holds no value. Its argument only sets variance and the auto
                // traits, which the model does not track, so a raw pointer there, the marker of
                // a type that is not Send, is named as a type without content.
                if adt.is_phantom_data() && args.type_at(0).is_raw_ptr() {
                    return Ok(self.app(name, vec!["Commonware.Erased".to_string()]));
                }
                Ok(self.app(name, self.args(*args, span)?))
            }
            ty::Closure(def, args) => {
                let sig = tcx.instantiate_bound_regions_with_erased(args.as_closure().sig());
                let ty::Tuple(inputs) = sig.inputs()[0].kind() else {
                    return self.ty_err(span, "closure inputs are not a tuple");
                };
                let f = self.fn_ty(inputs.iter().collect(), sig.output(), span)?;
                // A closure that owns a value whose drop runs code carries that drop
                // (fnstate.rs callables without state).
                if crate::fnstate::closure_owns_drop(self, *def)? {
                    return Ok(crate::fnstate::callable_ty(&f));
                }
                Ok(f)
            }
            // A fn pointer is the code of the function it points to (fnptr.rs).
            ty::FnPtr(..) => crate::fnptr::code_type(self, ty, span),
            ty::FnDef(def_id, args) => {
                let sig = tcx.fn_sig(*def_id).instantiate(tcx, args.skip_binder());
                let sig = tcx.instantiate_bound_regions_with_erased(sig.skip_normalization());
                self.fn_ty(sig.inputs().to_vec(), sig.output(), span)
            }
            ty::Coroutine(_, args) => {
                // The future of an async fn also yields the final value of every &mut it
                // captured (DESIGN.md section 4.4).
                let co = args.as_coroutine();
                let mut parts = vec![self.ty_in(co.return_ty(), span)?];
                for up in co.upvar_tys().iter() {
                    if let Some(inner) = mut_pointee(up) {
                        parts.push(self.ty_in(inner, span)?);
                    }
                }
                Ok(format!("(Future {})", product(parts)))
            }
            _ => self.ty_alias_or_dyn(ty, span),
        }
    }

    /// The arguments and the result of a closure type or of a type parameter that its bounds
    /// make a callable.
    pub fn callable_sig(&self, ty: Ty<'tcx>) -> Option<(Vec<Ty<'tcx>>, Ty<'tcx>)> {
        match ty.kind() {
            ty::Closure(_, args) => {
                let sig = self
                    .tcx
                    .instantiate_bound_regions_with_erased(args.as_closure().sig());
                let ty::Tuple(inputs) = sig.inputs()[0].kind() else {
                    return None;
                };
                Some((inputs.iter().collect(), sig.output()))
            }
            _ => self.fn_param(ty),
        }
    }

    /// The Lean type of a callable that keeps a mutable borrow (DESIGN.md 4.4, callables that
    /// keep a mutable borrow): Commonware.Std.FnSt over the state type, whose function takes
    /// the state first and returns its new value right after the result.
    pub fn fnst_ty(
        &self,
        inputs: Vec<Ty<'tcx>>,
        output: Ty<'tcx>,
        state: &str,
        span: Span,
    ) -> Res<String> {
        let mut parts = vec![state.to_string()];
        let mut ret = vec![self.ty_in(output, span)?, state.to_string()];
        for i in &inputs {
            parts.push(self.ty(*i, span)?);
            if mut_pointee(*i).is_some() {
                ret.push(self.ty(*i, span)?);
            }
        }
        if inputs.is_empty() {
            parts.push("Unit".into());
        }
        Ok(format!(
            "(Commonware.Std.FnSt {state} ({} → M {}))",
            parts.join(" → "),
            product(ret)
        ))
    }

    /// The Lean type of a callable that takes the drops of its caller's unwind edge as lent over
    /// its &mut arguments (fnstate.rs arg_lent): a function value whose last argument is that
    /// lent, one function of the new values of those arguments per destructor, as the lent of a
    /// generated function (drops_gen.rs lent_ty).
    pub fn arg_lent_ty(&self, inputs: &[Ty<'tcx>], output: Ty<'tcx>, span: Span) -> Res<String> {
        let mut parts = Vec::new();
        let mut ret = vec![self.ty_in(output, span)?];
        let mut muts = Vec::new();
        for i in inputs {
            let t = self.ty(*i, span)?;
            parts.push(t.clone());
            if mut_pointee(*i).is_some() {
                ret.push(t.clone());
                muts.push(t);
            }
        }
        parts.push(crate::drops_gen::lent_ty(&muts));
        Ok(format!(
            "({} \u{2192} M {})",
            parts.join(" \u{2192} "),
            product(ret)
        ))
    }

    /// The Lean type of a function value: arguments, then the result in M.
    pub(crate) fn fn_ty(&self, inputs: Vec<Ty<'tcx>>, output: Ty<'tcx>, span: Span) -> Res<String> {
        // Like a definition, a function value returns the new value of each &mut argument
        // after its result.
        let mut parts = Vec::new();
        let mut ret = vec![self.ty_in(output, span)?];
        for i in &inputs {
            parts.push(self.ty(*i, span)?);
            if mut_pointee(*i).is_some() {
                ret.push(self.ty(*i, span)?);
            }
        }
        if parts.is_empty() {
            parts.push("Unit".into());
        }
        Ok(format!(
            "({} \u{2192} M {})",
            parts.join(" \u{2192} "),
            product(ret)
        ))
    }
}

impl<'a, 'tcx> Cx<'a, 'tcx> {
    /// Associated types, opaque futures and boxed dyn futures.
    fn ty_alias_or_dyn(&self, ty: Ty<'tcx>, span: Span) -> Res<String> {
        let tcx = self.tcx;
        match ty.kind() {
            ty::Alias(_, alias) => match alias.kind {
                // The future of a trait method declared with impl Future: a computation, whatever
                // impl the type stands for, so every impl's future must owe nothing once its poll
                // panicked (drops_gen.rs rpitit_owes_nothing).
                ty::AliasTyKind::Projection { def_id } if self.future_output(ty).is_some() => {
                    if let Some(why) = crate::drops_gen::rpitit_owes_nothing(self, def_id)? {
                        return self.ty_err(span, format!("{ty} is the future of a trait method, which the translation writes as a computation that owes nothing once its poll panicked, and {why}: Rust drops that future as its poll left it"));
                    }
                    let out = self.future_output(ty).expect("checked");
                    Ok(format!("(Future {})", self.ty_in(out, span)?))
                }
                ty::AliasTyKind::Projection { def_id }
                    if tcx.is_impl_trait_in_trait(def_id)
                        && crate::stubgen::rpitit_field(self, def_id).is_none() =>
                {
                    Ok(self.hidden_type())
                }
                ty::AliasTyKind::Projection { def_id } => {
                    let tr = alias.trait_ref(tcx);
                    // The hidden result type of a method declared with impl Trait is a field of
                    // the class like an associated type (stubgen.rs rpitit_field). Its own
                    // parameters are lifetimes, which the translation erases.
                    let hidden = crate::stubgen::rpitit_field(self, def_id);
                    let own_args = if hidden.is_some() {
                        tr.args.len()
                    } else {
                        alias.args.len()
                    };
                    // Inside the class of this trait the associated type is a field in scope.
                    let own = *self.in_class.borrow() == Some(tr.def_id)
                        && tr.args == ty::GenericArgs::identity_for_item(tcx, tr.def_id);
                    if own && tr.args.len() == own_args {
                        let field = hidden
                            .clone()
                            .unwrap_or_else(|| crate::names::ident(tcx.item_name(def_id).as_str()));
                        if let Some((_, fixed)) =
                            self.class_pins.borrow().iter().find(|(n, _)| *n == field)
                        {
                            return Ok(fixed.clone());
                        }
                        return Ok(field);
                    }
                    if tr.args.len() != own_args {
                        return self.ty_err(span, format!("generic associated type {ty}"));
                    }
                    // An associated type of known types is the type the impl rustc chose gives
                    // it: Lean would need the instance of that impl to reduce it.
                    use rustc_middle::ty::TypeVisitableExt;
                    if !ty.has_param() && !ty.has_escaping_bound_vars() {
                        let normal = tcx.try_normalize_erasing_regions(
                            ty::TypingEnv::fully_monomorphized(),
                            ty::Unnormalized::new_wip(ty),
                        );
                        if let Some(normal) =
                            normal.ok().filter(|n| !matches!(n.kind(), ty::Alias(..)))
                        {
                            return self.ty_in(normal, span);
                        }
                    }
                    let trait_name = self.trait_name(tr.def_id)?;
                    self.class_names.borrow_mut().insert(trait_name.clone());
                    self.proj_reqs.borrow_mut().push(tr);
                    let assoc = hidden
                        .unwrap_or_else(|| crate::names::ident(tcx.item_name(def_id).as_str()));
                    Ok(self.app(format!("{trait_name}.{assoc}"), self.args(tr.args, span)?))
                }
                ty::AliasTyKind::Opaque { def_id } => match self.future_output(ty) {
                    Some(out) => Ok(format!("(Future {})", self.ty_in(out, span)?)),
                    None => match self.declared_hidden(def_id)? {
                        Some(name) if self.stub_hidden.borrow().is_none() => Ok(name),
                        // The hidden type of a generated function, as type checking found it.
                        None if self.stub_hidden.borrow().is_none() => {
                            match crate::drops::hidden_type(self, ty)? {
                                Some(hidden) => self.ty_in(hidden, span),
                                None => Ok(self.hidden_type()),
                            }
                        }
                        _ => Ok(self.hidden_type()),
                    },
                },

                _ => self.ty_err(span, format!("unsupported alias type {ty}")),
            },
            ty::Dynamic(preds, _) => match self.future_output(ty) {
                // A crate that makes stored futures keeps every dyn future as data (dynfut.rs).
                Some(out) if !self.cfg.dyn_futures.is_empty() => {
                    Ok(format!("(Commonware.DynFut {})", self.ty_in(out, span)?))
                }
                Some(out) => Ok(format!("(Future {})", self.ty_in(out, span)?)),
                // Any other trait object is a type without content. A value of it can be stored,
                // moved and dropped. Making one is an unsizing cast, which is not supported.
                None => match preds.principal_def_id() {
                    Some(tr) => {
                        let name = format!("{}.Dyn", self.lean_name(tr)?);
                        self.ext_dyns.borrow_mut().insert(name.clone());
                        Ok(name)
                    }
                    None => self.ty_err(
                        span,
                        format!("trait object {ty} has no trait to name it after"),
                    ),
                },
            },
            _ => self.ty_err(span, format!("unsupported type {ty}")),
        }
    }

    /// The type of a future that is polled or awaited, with its references, Box and Pin layers
    /// removed (peel). A Pin that peel leaves is refused: Rust polls the target of its pointer
    /// through that pointer's DerefMut, which the translation of the Pin as its pointer would
    /// skip (unpinned).
    pub fn future_peel(&self, ty: Ty<'tcx>, span: Span) -> Res<Ty<'tcx>> {
        let t = peel(ty);
        if t.ty_adt_def().is_some_and(|a| a.is_pin()) {
            return self.err(span, format!("a future of type {ty}: a Pin over a pointer that is not a reference or a Box. Rust polls the target of that pointer through its DerefMut, which the translation would skip"));
        }
        Ok(t)
    }

    /// True when a value of this type is erased observability state.
    pub fn is_erased_ty(&self, ty: Ty<'tcx>) -> Res<bool> {
        let shared = [rustc_span::sym::Arc, rustc_span::sym::Rc];
        Ok(match peel(ty).kind() {
            // Arc and Rc translate to their content, like references.
            ty::Adt(adt, args)
                if shared
                    .iter()
                    .any(|s| self.tcx.is_diagnostic_item(*s, adt.did())) =>
            {
                self.is_erased_ty(args.type_at(0))?
            }
            ty::Adt(adt, _) => self.class(adt.did())? == Class::Erased,
            _ => false,
        })
    }

    /// The output type when ty is a future the translation knows: a coroutine, an opaque
    /// type bounded by Future, or a dyn Future. Box and Pin layers are looked through.
    pub fn future_output(&self, ty: Ty<'tcx>) -> Option<Ty<'tcx>> {
        let tcx = self.tcx;
        let lang = tcx.lang_items().future_output();
        match peel(ty).kind() {
            // A type parameter that the bounds in scope make a future.
            ty::Param(_) => self.env.borrow().iter().find_map(|clause| {
                let proj = tcx.instantiate_bound_regions_with_erased(clause.as_projection_clause()?);
                let is_output = matches!(proj.projection_term.kind, ty::AliasTermKind::ProjectionTy { def_id } if Some(def_id) == lang);
                (is_output && proj.projection_term.self_ty() == peel(ty)).then(|| proj.term.expect_type())
            }),
            ty::Coroutine(_, args) => Some(args.as_coroutine().return_ty()),
            ty::Alias(_, alias) => {
                // An opaque type, or the hidden return type of a trait method declared with
                // impl Future, is a future when one of its bounds fixes Future::Output.
                let def_id = match alias.kind {
                    ty::AliasTyKind::Opaque { def_id } => def_id,
                    ty::AliasTyKind::Projection { def_id } if tcx.is_impl_trait_in_trait(def_id) => def_id,
                    _ => return None,
                };
                for item in tcx.explicit_item_bounds(def_id).iter_instantiated_copied(tcx, alias.args) {
                    let (clause, _) = item.skip_normalization();
                    let Some(proj) = clause.as_projection_clause() else { continue };
                    let proj = tcx.instantiate_bound_regions_with_erased(proj);
                    if matches!(proj.projection_term.kind, ty::AliasTermKind::ProjectionTy { def_id } if Some(def_id) == lang) {
                        return Some(proj.term.expect_type());
                    }
                }
                None
            }
            ty::Dynamic(preds, _) => preds.projection_bounds().find_map(|p| {
                let p = tcx.instantiate_bound_regions_with_erased(p);
                (Some(p.def_id) == lang).then(|| p.term.expect_type())
            }),
            _ => None,
        }
    }

    /// The opaque Lean type that the declaration of a function of another crate or of an opaque
    /// item gives its result type written impl Trait (stubgen.rs fn_stub_in), when the function
    /// has no type parameters. None for a function that is generated or modelled by hand.
    pub fn declared_hidden(&self, opaque: rustc_hir::def_id::DefId) -> Res<Option<String>> {
        let tcx = self.tcx;
        let owner = tcx.parent(opaque);
        if !matches!(
            tcx.def_kind(owner),
            rustc_hir::def::DefKind::Fn | rustc_hir::def::DefKind::AssocFn
        ) || self.is_generated(owner)?
        {
            return Ok(None);
        }
        let name = self.lean_name(owner)?;
        if self.written.contains_key(&name) || tcx.generics_of(owner).requires_monomorphization(tcx)
        {
            return Ok(None);
        }
        Ok(Some(format!("({name}.Hidden)")))
    }

    /// The Lean text for a result type written impl Trait that is not a future, when neither a
    /// declaration nor type checking names its hidden type: extracted code leaves it to Lean,
    /// which infers it from the body. A generated declaration cannot do that and names an
    /// opaque type of its own instead.
    fn hidden_type(&self) -> String {
        match &*self.stub_hidden.borrow() {
            Some(name) => {
                self.stub_hidden_used.set(true);
                name.clone()
            }
            None => "_".to_string(),
        }
    }

    /// The Lean class name of a trait. An external trait is recorded as an external.
    pub fn trait_name(&self, trait_id: rustc_hir::def_id::DefId) -> Res<String> {
        let name = self.lean_name(trait_id)?;
        if self.class(trait_id)? == Class::Extract {
            return Err(format!(
                "local trait {name}: class extraction is not implemented, list it under opaque"
            ));
        }
        self.external(&name, format!("trait {}", self.tcx.def_path_str(trait_id)));
        if !self.ext_traits.borrow().contains(&trait_id) {
            self.ext_traits.borrow_mut().push(trait_id);
        }
        Ok(name)
    }
}

impl<'a, 'tcx> Cx<'a, 'tcx> {
    /// The instances a local data type needs because its fields name associated types
    /// (a field of type E::Blob needs Storage E). They become binders of the Lean type, and
    /// every definition that mentions the type asks for them in turn.
    pub fn adt_reqs(&self, def: rustc_hir::def_id::DefId) -> Res<Vec<ty::TraitRef<'tcx>>> {
        let tcx = self.tcx;
        if let Some(done) = self.adt_req_memo.borrow().get(&def) {
            return Ok(done.clone());
        }
        // A recursive type finds this entry and adds nothing.
        self.adt_req_memo.borrow_mut().insert(def, Vec::new());
        let mut out: Vec<ty::TraitRef<'tcx>> = Vec::new();
        for field in tcx.adt_def(def).all_fields() {
            let fty = tcx
                .type_of(field.did)
                .instantiate_identity()
                .skip_normalization();
            for arg in fty.walk() {
                let Some(t) = arg.as_type() else { continue };
                let found = match t.kind() {
                    ty::Alias(_, alias) => match alias.kind {
                        ty::AliasTyKind::Projection { def_id }
                            if !tcx.is_impl_trait_in_trait(def_id) =>
                        {
                            vec![alias.trait_ref(tcx)]
                        }
                        _ => vec![],
                    },
                    ty::Adt(inner, args)
                        if inner.did() != def
                            && (self.class(inner.did())? == Class::Extract
                                || self.is_imported_type(inner.did())?) =>
                    {
                        self.adt_reqs(inner.did())?
                            .into_iter()
                            .map(|tr| {
                                ty::EarlyBinder::bind(tcx, tr)
                                    .instantiate(tcx, *args)
                                    .skip_normalization()
                            })
                            .collect()
                    }
                    _ => vec![],
                };
                for tr in found {
                    if !out.contains(&tr) {
                        out.push(tr);
                    }
                }
            }
        }
        self.adt_req_memo.borrow_mut().insert(def, out.clone());
        Ok(out)
    }
}

/// Type parameters whose bounds fix what kind of value they are.
impl<'a, 'tcx> Cx<'a, 'tcx> {
    /// The argument and result types when ty is a type parameter that the bounds in scope
    /// make a callable (F: FnOnce(A, B) -> R).
    pub fn fn_param(&self, ty: Ty<'tcx>) -> Option<(Vec<Ty<'tcx>>, Ty<'tcx>)> {
        let tcx = self.tcx;
        let lang = tcx.lang_items().fn_once_output();
        if !matches!(ty.kind(), ty::Param(_)) {
            return None;
        }
        self.env.borrow().iter().find_map(|clause| {
            let proj = tcx.instantiate_bound_regions_with_erased(clause.as_projection_clause()?);
            let is_output = matches!(proj.projection_term.kind, ty::AliasTermKind::ProjectionTy { def_id } if Some(def_id) == lang);
            if !is_output || proj.projection_term.self_ty() != ty {
                return None;
            }
            let ty::Tuple(inputs) = proj.projection_term.args.type_at(1).kind() else { return None };
            Some((inputs.iter().collect(), proj.term.expect_type()))
        })
    }

    /// The type parameters of an item that its own bounds make a future (true) or a
    /// callable (false). They translate to Future T or a function type, so they are not
    /// Lean type parameters and are never passed by name.
    pub fn shaped_params(&self, def: rustc_hir::def_id::DefId) -> Vec<(u32, bool)> {
        let tcx = self.tcx;
        let outer = self.enter(def);
        let generics = tcx.generics_of(tcx.typeck_root_def_id(def));
        let mut out = Vec::new();
        for i in 0..generics.count() {
            let p = generics.param_at(i, tcx);
            if !matches!(p.kind, ty::GenericParamDefKind::Type { .. }) {
                continue;
            }
            let t = Ty::new_param(tcx, p.index, p.name);
            if self.future_output(t).is_some() {
                out.push((p.index, true));
            } else if self.fn_param(t).is_some() {
                out.push((p.index, false));
            }
        }
        *self.env.borrow_mut() = outer;
        out
    }
}
