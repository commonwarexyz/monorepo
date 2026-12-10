//! The visibility of generated code, Extracted/<crate>/visibility.txt: for each generated
//! function, each field of a generated structure, each generated type, and each class generated
//! for a trait of the crate or for a bound that fixes its associated types, whether rustc's
//! effective visibility makes it reachable from outside the crate as public (level Reachable: a
//! pub item of the crate's API, a pub method of an exported type, a pub field of an exported
//! struct, a pub type or trait that a pub signature names). A statement over the exposed
//! interface names exported items only, and reaches an impl only at exported types and traits
//! (Proofs/Interface/StatementGuard.lean), and the status page reads the file
//! (Core/StatusRender.lean, loadVisibility). check.sh keeps it current with the generated tree.
//!
//! ```text
//!  # provenance
//!  field<TAB>commonware_utils.cache.Cache.slots<TAB>internal
//!  fn<TAB>commonware_utils.cache.Cache.get<TAB>exported
//!  fn<TAB>commonware_utils.cache.Cache.insert<TAB>internal
//!  trait<TAB>commonware_codec.codec.Write<TAB>exported
//!  type<TAB>commonware_utils.cache.Cache<TAB>exported
//!  type<TAB>commonware_utils.cache.Entry<TAB>internal
//! ```
//!
//! rustc makes an impl reachable when its trait and its self type are, so the types and traits
//! decide which generated instances a statement may use.
//!
//! A closure or async body is no item of its own: it is internal, and the status page relates
//! it to the function that returns it.
//!
//! A method of a trait impl for a type that only an impl Trait of a pub signature reaches is
//! internal, though a caller outside reaches it through that impl Trait: rustc's level for such
//! a type (ReachableThroughImplTrait) covers its impls of every trait, also those the impl Trait
//! does not expose. So a statement over such a method is refused rather than allowed too often.

use crate::{cx::Cx, ir::Res};
use rustc_hir::def_id::DefId;
use std::path::Path;

/// Writes visibility.txt of the crate into dir: the functions, types and classes by their Lean
/// names and the fields of the structures by their Lean projections, sorted.
pub fn write(cx: &Cx<'_, '_>, dir: &Path, fns: &[(String, DefId)], adts: &[DefId]) -> Res<()> {
    let tcx = cx.tcx;
    let effective = tcx.effective_visibilities(());
    let exported = |d: DefId| d.as_local().is_some_and(|l| effective.is_reachable(l));
    let word = |e: bool| if e { "exported" } else { "internal" };
    let mut lines: Vec<String> = fns
        .iter()
        .map(|(name, def)| format!("fn\t{name}\t{}\n", word(exported(*def))))
        .collect();
    for def in adts {
        let adt = tcx.adt_def(*def);
        let owner = cx.lean_name(*def)?;
        lines.push(format!("type\t{owner}\t{}\n", word(exported(*def))));
        if !adt.is_struct() {
            continue;
        }
        for f in adt.all_fields() {
            let field = crate::fields::name(tcx, f)?;
            lines.push(format!(
                "field\t{owner}.{field}\t{}\n",
                word(exported(*def) && exported(f.did))
            ));
        }
    }
    // The code types of fn pointers name functions of the crate (fnptr.rs).
    lines.extend(crate::fnptr::visibility_lines(cx));
    // The traits of the crate whose classes the generated files declare: those the extraction
    // named, less those a hand model declares.
    let named: Vec<(String, DefId)> = cx
        .lean_names
        .borrow()
        .iter()
        .map(|(n, d)| (n.clone(), *d))
        .collect();
    for (name, def) in named {
        if def.is_local()
            && tcx.def_kind(def) == rustc_hir::def::DefKind::Trait
            && cx.generated_class(def)?
        {
            lines.push(format!("trait\t{name}\t{}\n", word(exported(def))));
        }
    }
    // The class of a bound that fixes associated types of such a trait (emit_fn.rs pinned,
    // Read.Cfg_Unit for Read<Cfg = ()>) has the visibility of the trait it bounds.
    let pinned: Vec<(String, DefId)> = cx
        .pin_classes
        .borrow()
        .iter()
        .map(|(n, (d, _))| (n.clone(), *d))
        .collect();
    for (name, def) in pinned {
        if def.is_local() && cx.generated_class(def)? {
            lines.push(format!("trait\t{name}\t{}\n", word(exported(def))));
        }
    }
    lines.sort();
    lines.dedup();
    let text: String = std::iter::once(crate::provenance::list())
        .chain(lines)
        .collect();
    let path = dir.join("visibility.txt");
    std::fs::write(&path, text).map_err(|e| format!("write {}: {e}", path.display()))
}
