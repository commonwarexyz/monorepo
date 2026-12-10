//! Maps Rust def paths to Lean names (DESIGN.md section 4.2).

use crate::ir::Res;
use rustc_hir::{def_id::DefId, definitions::DefPathData};
use rustc_middle::ty::{self, Ty, TyCtxt};

/// True for an inline const block (`const { .. }` in a body): an anonymous constant that rustc
/// checks with the body around it and evaluates once per instance of that body.
pub fn is_inline_const(tcx: TyCtxt<'_>, def: DefId) -> bool {
    tcx.def_kind(def) == rustc_hir::def::DefKind::AnonConst
        && tcx.anon_const_kind(def) == ty::AnonConstKind::NonTypeSystemInline
}

/// Path components of an item: crate, modules, then the item.
///
/// An impl block contributes the short name of its self type. A trait impl adds the trait
/// name after it. A closure contributes closure_N.
pub fn path<'tcx>(tcx: TyCtxt<'tcx>, def_id: DefId) -> Res<Vec<String>> {
    let mut rev: Vec<String> = Vec::new();
    let mut cur = def_id;
    loop {
        let key = tcx.def_key(cur);
        match key.disambiguated_data.data {
            DefPathData::CrateRoot => {
                rev.push(tcx.crate_name(cur.krate).to_string());
                break;
            }
            DefPathData::TypeNs(s) | DefPathData::ValueNs(s) => rev.push(s.to_string()),
            DefPathData::Impl => {
                let self_ty = tcx.type_of(cur).instantiate_identity().skip_normalization();
                if tcx.impl_opt_trait_ref(cur).is_some() {
                    rev.push(impl_trait_name(tcx, cur)?);
                }
                rev.push(short_type_name(tcx, self_ty)?);
            }
            DefPathData::Closure => {
                rev.push(format!("closure_{}", key.disambiguated_data.disambiguator));
            }
            DefPathData::Ctor => {}
            DefPathData::AnonConst => {
                rev.push(format!("const_{}", key.disambiguated_data.disambiguator));
            }
            other => {
                return Err(format!(
                    "{}: unsupported def path component {:?}",
                    tcx.def_path_str(def_id),
                    other
                ));
            }
        }
        cur = tcx.parent(cur);
    }
    rev.reverse();
    Ok(rev)
}

/// The name a trait impl takes from its trait. The type arguments of the trait tell impls of
/// one trait apart: From<metadata::Error> and From<runtime::Error> for one error type. Two
/// impls of one module whose names agree that way also name the arguments of those types.
///
/// ```text
///  impl From<Vec<u8>> for IoBufs        From_alloc_vec_Vec         alone in its module
///  impl From<Vec<u8>> for IoBufs        From_alloc_vec_Vec_U8      next to From<Vec<IoBuf>>
///  impl From<Vec<IoBuf>> for IoBufs     From_alloc_vec_Vec_IoBuf
///  impl<const N> From<[u8; N]> for ..   From_Array_U8              next to From<[IoBufMut; N]>
/// ```
fn impl_trait_name(tcx: TyCtxt<'_>, imp: DefId) -> Res<String> {
    thread_local! {
        static NAMES: std::cell::RefCell<std::collections::HashMap<DefId, String>> = Default::default();
    }
    if let Some(n) = NAMES.with(|m| m.borrow().get(&imp).cloned()) {
        return Ok(n);
    }
    let short = trait_part(tcx, imp, false)?;
    let self_name = short_type_name(
        tcx,
        tcx.type_of(imp).instantiate_identity().skip_normalization(),
    )?;
    let trait_id = tcx.impl_trait_id(imp);
    let impls = tcx.trait_impls_of(trait_id);
    let others = impls
        .blanket_impls()
        .iter()
        .chain(impls.non_blanket_impls().values().flatten());
    let mut clash = false;
    for o in
        others.filter(|o| **o != imp && o.krate == imp.krate && tcx.parent(**o) == tcx.parent(imp))
    {
        let same_self = short_type_name(
            tcx,
            tcx.type_of(*o).instantiate_identity().skip_normalization(),
        )
        .is_ok_and(|n| n == self_name);
        if same_self && trait_part(tcx, *o, false).is_ok_and(|n| n == short) {
            clash = true;
            break;
        }
    }
    let name = if clash {
        trait_part(tcx, imp, true)?
    } else {
        short
    };
    NAMES.with(|m| m.borrow_mut().insert(imp, name.clone()));
    Ok(name)
}

/// The trait name and its type arguments. With full, the arguments of a data type and the
/// element of an array, a slice or a reference are named too.
fn trait_part(tcx: TyCtxt<'_>, imp: DefId, full: bool) -> Res<String> {
    let tr = tcx
        .impl_opt_trait_ref(imp)
        .expect("trait impl")
        .instantiate_identity()
        .skip_normalization();
    let mut name = tcx.item_name(tr.def_id).to_string();
    for arg in tr.args.iter().skip(1).filter_map(|a| a.as_type()) {
        let part = match arg.kind() {
            ty::Adt(adt, args) => {
                let mut part = path(tcx, adt.did())?.join("_");
                if full {
                    for t in args
                        .iter()
                        .filter_map(|a| a.as_type())
                        .filter(|t| !matches!(t.kind(), ty::Param(_)))
                    {
                        part.push('_');
                        part.push_str(&short_type_name(tcx, t)?);
                    }
                }
                part
            }
            ty::Array(t, _) | ty::Slice(t) if full => format!(
                "{}_{}",
                short_type_name(tcx, arg)?,
                short_type_name(tcx, *t)?
            ),
            _ => short_type_name(tcx, arg)?,
        };
        name.push('_');
        name.push_str(&part);
    }
    Ok(name)
}

/// Set while a crate with raw memory on is extracted: the inherent impls of the raw pointer
/// types then have names (MutPtrT, ConstPtrT), so passes can name their methods.
pub static RAW_POINTER_IMPLS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// The name an impl block takes from its self type.
fn short_type_name<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Res<String> {
    Ok(match ty.kind() {
        ty::Adt(adt, args) => {
            // impl Atomic<u64> and impl Atomic<usize> are different namespaces.
            let mut name = tcx.item_name(adt.did()).to_string();
            for arg in args
                .iter()
                .filter_map(|a| a.as_type())
                .filter(|t| !matches!(t.kind(), ty::Param(_)))
            {
                name.push('_');
                name.push_str(&short_type_name(tcx, arg)?);
            }
            name
        }
        ty::Bool => "Bool".into(),
        ty::Char => "Char".into(),
        ty::Str => "Str".into(),
        ty::Int(_) | ty::Uint(_) => crate::types::int_name(ty).expect("int"),
        ty::Slice(_) => "Slice".into(),
        ty::Array(..) => "Array".into(),
        ty::Ref(_, inner, _) => format!("Ref{}", short_type_name(tcx, *inner)?),
        ty::Tuple(_) => "Tuple".into(),
        ty::Param(p) => p.name.to_string(),
        ty::RawPtr(inner, m) if RAW_POINTER_IMPLS.load(std::sync::atomic::Ordering::Relaxed) => {
            format!(
                "{}Ptr{}",
                if m.is_mut() { "Mut" } else { "Const" },
                short_type_name(tcx, *inner)?
            )
        }
        _ => return Err(format!("impl self type {ty} has no Lean name")),
    })
}

/// The glob-matching form of a path.
pub fn rust_path(parts: &[String]) -> String {
    parts.join("::")
}

/// The dotted Lean name of a path.
pub fn lean_path(parts: &[String]) -> String {
    parts.iter().map(|p| ident(p)).collect::<Vec<_>>().join(".")
}

/// A Lean name with a suffix such as 'lend on its last component. An escaped last component
/// takes the suffix inside its guillemets: \u{ab}with'lend\u{bb}, not \u{ab}with\u{bb}'lend.
pub fn suffixed(name: &str, suffix: &str) -> String {
    match name.strip_suffix('\u{bb}') {
        Some(stem) if !suffix.is_empty() => format!("{stem}{suffix}\u{bb}"),
        _ => format!("{name}{suffix}"),
    }
}

/// Escapes a component that Lean reserves.
pub fn ident(name: &str) -> String {
    const RESERVED: &[&str] = &[
        "at",
        "by",
        "do",
        "end",
        "from",
        "fun",
        "if",
        "in",
        "let",
        "then",
        "else",
        "match",
        "with",
        "where",
        "open",
        "def",
        "theorem",
        "instance",
        "class",
        "structure",
        "show",
        "have",
        "namespace",
        "section",
        "import",
        "variable",
        "universe",
        "mut",
        "for",
        "return",
        "Type",
        "Prop",
        "Sort",
        "example",
        "export",
        "local",
        "macro",
        "syntax",
        "deriving",
        "extends",
        "inductive",
        "private",
        "protected",
        "partial",
        "unsafe",
        "using",
        "set_option",
        "attribute",
        "abbrev",
        "axiom",
        "opaque",
        "prefix",
        "infix",
        "notation",
        "termination_by",
        "decreasing_by",
        "calc",
        "nomatch",
        "try",
        "catch",
        "finally",
        "unless",
        "break",
        "continue",
        "then",
        "of",
        "rec",
    ];
    if RESERVED.contains(&name) {
        format!("\u{ab}{name}\u{bb}")
    } else {
        name.to_string()
    }
}
