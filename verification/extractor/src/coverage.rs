//! The coverage table of one crate, written by every extraction run.
//!
//! It lists each function in every source file that the run touched. A function that the run
//! did not extract is tried on its own, so the table says whether it would extract or which
//! hard error stops it.
//!
//! ```text
//!  extracted      part of Funs.lean
//!  opaque         cut by an opaque pattern, with the reason given in targets.toml
//!  erased         observability, removed
//!  not selected   no root reaches it. It would extract
//!  blocked        it does not extract. The detail is the hard error and its location
//! ```

use crate::{
    config::glob,
    cx::{Class, Cx},
    ir::Res,
    names,
};
use rustc_hir::{
    def::DefKind,
    def_id::{DefId, LOCAL_CRATE},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    path::Path,
};

/// File and line of a definition, as rustc names them.
fn location(cx: &Cx<'_, '_>, def: DefId) -> (String, usize) {
    let text = cx.loc(cx.tcx.def_span(def));
    let mut parts = text.split(':');
    let file = parts.next().unwrap_or("").to_string();
    (file, parts.next().and_then(|l| l.parse().ok()).unwrap_or(0))
}

pub fn write<'tcx>(cx: &Cx<'_, 'tcx>, krate: &str, out: &Path) -> Res<()> {
    let tcx = cx.tcx;
    let extracted: HashSet<DefId> = cx
        .progress
        .borrow()
        .iter()
        .filter(|(_, v)| v.is_some())
        .map(|(k, _)| *k)
        .collect();
    // The files the run touched: where it extracted something or cut something off.
    let mut files: BTreeSet<String> = extracted.iter().map(|d| location(cx, *d).0).collect();
    files.extend(
        cx.ext_fns
            .borrow()
            .values()
            .filter(|v| v.0.is_local())
            .map(|v| location(cx, v.0).0),
    );
    let mut rows: BTreeMap<(String, usize), (String, &'static str, String)> = BTreeMap::new();
    for local in tcx.hir_crate_items(()).definitions() {
        let def = local.to_def_id();
        if !matches!(tcx.def_kind(def), DefKind::Fn | DefKind::AssocFn)
            || tcx.hir_maybe_body_owned_by(local).is_none()
        {
            continue;
        }
        let (file, line) = location(cx, def);
        let Ok(parts) = names::path(tcx, def) else {
            continue;
        };
        if !files.contains(&file) {
            continue;
        }
        let path = names::rust_path(&parts);
        let name = parts[parts.len().saturating_sub(2)..].join("::");
        let (status, detail) = if extracted.contains(&def) {
            ("extracted", String::new())
        } else {
            let reason = cx
                .cfg
                .opaque
                .iter()
                .position(|p| glob(p, &path))
                .map(|i| cx.cfg.opaque_reasons[i].clone());
            // Try the function on its own. The error of a callee counts as its own.
            let trial = crate::extract::dry_run(cx, def)
                .err()
                .map(|e| e.replace('|', "/").replace('\n', " "));
            match (cx.class(def)?, reason, trial) {
                (Class::Erased, ..) => ("erased", String::new()),
                // A cut that targets.toml marks as blocked is reported with today's error.
                (_, Some(reason), Some(e)) if reason.starts_with("blocked") => ("blocked", e),
                (_, Some(reason), None) if reason.starts_with("blocked") => {
                    ("opaque", format!("{reason}. It extracts now"))
                }
                (_, Some(reason), None) => ("opaque", reason),
                (_, Some(reason), Some(e)) => {
                    ("opaque", format!("{reason}. Does not extract: {e}"))
                }
                (_, None, None) => ("not selected", String::new()),
                (_, None, Some(e)) => ("blocked", e),
            }
        };
        rows.insert((file, line), (name, status, detail));
    }
    let mut text = format!("{}## {krate}\n", crate::provenance::markdown());
    let mut current = String::new();
    for ((file, line), (name, status, detail)) in &rows {
        if *file != current {
            current = file.clone();
            let count = |s: &str| {
                rows.iter()
                    .filter(|(k, v)| k.0 == *file && v.1 == s)
                    .count()
            };
            text.push_str(&format!(
                "\n### {file}\n\nextracted {}, opaque {}, erased {}, not selected {}, blocked {}\n\n| line | function | status | detail |\n| --- | --- | --- | --- |\n",
                count("extracted"), count("opaque"), count("erased"), count("not selected"), count("blocked")
            ));
        }
        text.push_str(&format!("| {line} | {name} | {status} | {detail} |\n"));
    }
    let path = out.join(krate).join("coverage.md");
    std::fs::write(&path, text).map_err(|e| format!("write {}: {e}", path.display()))
}

/// The items that the extracted code of this crate uses and that are not generated from
/// their Rust source, written as unextracted.md: every Commonware item, and a count per
/// crate for the dependencies and for core, alloc and std.
///
/// ```text
///  written directly   a hand model in Std defines the name, or a hand instance covers the impl
///  declared           a generated declaration with the right shape and no behaviour
///  generated class    the class of a trait of this crate, generated from its definition
/// ```
///
/// An item that an imported extracted crate defines is generated there and is not listed.
/// The status of a trait of the extracted crate in unextracted.md.
pub const GENERATED_CLASS: &str = "generated class";

pub fn write_unextracted(cx: &Cx<'_, '_>, krate: &str, out: &Path) -> Res<()> {
    let mut rows = String::new();
    // Per crate that is not ours: items written directly, items declared.
    let mut others: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for (lean, rust) in cx.externals.borrow().iter() {
        let (origin, status) = if lean.starts_with("instance ") {
            // An impl belongs to the crate that wrote it, whatever its type arguments.
            let Some(imp) = cx.ext_impl_of.borrow().get(lean).copied() else {
                continue;
            };
            let status = cx
                .impl_status
                .borrow()
                .get(&imp)
                .cloned()
                .unwrap_or_else(|| "declared by an imported crate".to_string());
            if status == crate::stubgen::IMPORTED || status == crate::stubgen::GENERATED {
                continue;
            }
            (cx.tcx.crate_name(imp.krate).to_string(), status)
        } else if let Some(module) = cx.written.get(lean) {
            (
                lean.split('.').next().unwrap_or("").to_string(),
                format!("written directly: {module}"),
            )
        } else if cx.provided.contains(lean) {
            continue;
        } else if rust.starts_with("trait ")
            && cx.tcx.crate_name(LOCAL_CRATE).as_str() == lean.split('.').next().unwrap_or("")
        {
            // A trait of this crate: stubgen writes its class from the trait definition, and
            // the impls of the crate define its methods.
            (
                lean.split('.').next().unwrap_or("").to_string(),
                GENERATED_CLASS.to_string(),
            )
        } else {
            (
                lean.split('.').next().unwrap_or("").to_string(),
                "declared: no behaviour".to_string(),
            )
        };
        if origin.starts_with("commonware_") {
            rows.push_str(&format!(
                "| {origin} | {} | {} | {status} |\n",
                lean.replace('|', "/"),
                rust.replace('|', "/")
            ));
        } else {
            let entry = others.entry(origin).or_default();
            if status.starts_with("written") {
                entry.0 += 1
            } else {
                entry.1 += 1
            }
        }
    }
    let mut text = format!(
        "{}### {krate}\n\n| defined in | Lean name or instance | Rust item | status |\n| --- | --- | --- | --- |\n{rows}",
        crate::provenance::markdown()
    );
    text.push_str("\nItems of other crates, by the crate that defines them. externals.txt names each one.\n\n| crate | written directly | declared |\n| --- | --- | --- |\n");
    for (origin, (written, declared)) in &others {
        text.push_str(&format!("| {origin} | {written} | {declared} |\n"));
    }
    let path = out.join(krate).join("unextracted.md");
    std::fs::write(&path, text).map_err(|e| format!("write {}: {e}", path.display()))
}
