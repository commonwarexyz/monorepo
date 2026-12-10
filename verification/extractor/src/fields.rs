//! The proof-side names and the order of struct fields: verification/fields.toml, which the
//! driver reads from the file that COMMONWARE_EXTRACT_FIELDS names (without it, every struct
//! keeps the Rust names and order of its fields).
//!
//! ```text
//! [commonware_runtime::utils::buffer::paged::writer::Writer]
//! buffer = "buffer"        proof-side name = "Rust field"
//! ```
//!
//! A section lists every field of its struct, a tuple field by its index (_0 = "0"). The
//! generated Lean writes a listed struct with the proof-side names in the order of the section
//! and tags it fields_table (Core/FieldTable.lean). It names a field by its proof-side name
//! everywhere it names one: the structure, its projections and updates, the drop steps of its
//! destructor, visibility.txt and the prime of a method that has the name of a field. A
//! constructor takes its arguments in the order of the section.
//!
//! ```text
//!  Rust                       table                     Lean
//!  struct S { a: u8,          [krate::S]                structure S where
//!             b: u16 }        second = "b"                second : U16
//!                             first = "a"                 first : U8
//!                                                       attribute [fields_table] S
//!  S { a: x, b: y }                                     (S.mk y x)
//! ```
//!
//! A rename or a reorder of the Rust fields is then a change of the table, and neither the
//! generated Lean nor a proof changes. Two things still follow the Rust: the names of bound
//! variables that rustc derives from a field path (a closure that captures self.buffer takes
//! self__buffer), which no statement reads, and the destructor, which drops the fields in the
//! order of their Rust declaration as Rust does. The run that extracts the crate of a section
//! checks it: the section names a struct of that crate, its entries name each field of it
//! exactly once, and the proof-side names differ. Every run checks that each section names a
//! crate that targets.toml extracts, so no section is left unchecked.

use crate::ir::Res;
use rustc_abi::FieldIdx;
use rustc_hir::def::DefKind;
use rustc_middle::ty::{self, TyCtxt};
use rustc_span::def_id::DefId;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

/// A section of the table: its line, and per entry the proof-side name, the Rust field and the
/// line.
struct Section {
    line: usize,
    entries: Vec<(String, String, usize)>,
}

/// The file the table was read from and its sections by struct path.
struct Table {
    file: String,
    sections: BTreeMap<String, Section>,
}

static TABLE: OnceLock<Result<Table, String>> = OnceLock::new();

fn is_ident(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A Rust field: an identifier, or the index of a tuple field.
fn is_field(s: &str) -> bool {
    is_ident(s) || (!s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
}

/// Reads the table. A line other than a section, an entry, a comment or a blank is an error.
fn parse(file: &str, text: &str) -> Result<Table, String> {
    let mut sections: BTreeMap<String, Section> = BTreeMap::new();
    let mut current: Option<String> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some(path) = l.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            if path.split("::").count() < 2 || !path.split("::").all(is_ident) {
                return Err(format!(
                    "{file}:{line}: a section is [crate::path::Struct], not [{path}]"
                ));
            }
            if sections.contains_key(path) {
                return Err(format!("{file}:{line}: a second section [{path}]"));
            }
            sections.insert(
                path.to_string(),
                Section {
                    line,
                    entries: Vec::new(),
                },
            );
            current = Some(path.to_string());
            continue;
        }
        let entry = l.split_once('=').map(|(k, v)| (k.trim(), v.trim()));
        let field = entry
            .and_then(|(_, v)| v.strip_prefix('"')?.strip_suffix('"'))
            .filter(|f| is_field(f));
        let (Some((name, _)), Some(field)) = (entry, field) else {
            return Err(format!(
                "{file}:{line}: expected name = \"field\", a [section] or a comment"
            ));
        };
        if !is_ident(name) {
            return Err(format!(
                "{file}:{line}: the proof-side name {name} is no identifier"
            ));
        }
        let Some(sec) = current.as_ref().and_then(|c| sections.get_mut(c)) else {
            return Err(format!("{file}:{line}: an entry before the first section"));
        };
        sec.entries
            .push((name.to_string(), field.to_string(), line));
    }
    Ok(Table {
        file: file.to_string(),
        sections,
    })
}

fn table() -> Res<&'static Table> {
    TABLE
        .get_or_init(|| {
            let Some(path) = std::env::var_os("COMMONWARE_EXTRACT_FIELDS") else {
                return Ok(Table {
                    file: String::new(),
                    sections: BTreeMap::new(),
                });
            };
            let file = path.to_string_lossy().into_owned();
            let text = std::fs::read_to_string(&path).map_err(|e| format!("{file}: {e}"))?;
            parse(&file, &text)
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// The path and section of struct `def` when the table lists it. Only a struct whose name ends
/// the path of a section has its own path computed.
fn section_of(
    tcx: TyCtxt<'_>,
    t: &'static Table,
    def: DefId,
) -> Res<Option<(&'static str, &'static Section)>> {
    if tcx.def_kind(def) != DefKind::Struct {
        return Ok(None);
    }
    let item = tcx.item_name(def);
    if !t
        .sections
        .keys()
        .any(|p| p.rsplit("::").next() == Some(item.as_str()))
    {
        return Ok(None);
    }
    let path = crate::names::rust_path(&crate::names::path(tcx, def)?);
    Ok(t.sections
        .get_key_value(&path)
        .map(|(p, s)| (p.as_str(), s)))
}

/// Checks the sections of crate `krate` against its structs, and that every section names one
/// of `crates`, the crates that targets.toml extracts.
pub fn check(tcx: TyCtxt<'_>, krate: &str, crates: &[&str]) -> Res<()> {
    let t = table()?;
    for (path, sec) in &t.sections {
        if !crates.contains(&path.split("::").next().unwrap_or_default()) {
            return Err(format!(
                "{}:{}: [{path}] names no crate that targets.toml extracts",
                t.file, sec.line
            ));
        }
    }
    let mut found: BTreeSet<&str> = BTreeSet::new();
    for local in tcx.hir_crate_items(()).definitions() {
        let def = local.to_def_id();
        let Some((path, sec)) = section_of(tcx, t, def)? else {
            continue;
        };
        found.insert(path);
        let fields: Vec<String> = tcx
            .adt_def(def)
            .non_enum_variant()
            .fields
            .iter()
            .map(|f| f.name.to_string())
            .collect();
        let mut rust = BTreeSet::new();
        let mut proof = BTreeSet::new();
        for (name, field, line) in &sec.entries {
            if !fields.contains(field) {
                return Err(format!("{}:{line}: {path} has no field {field}", t.file));
            }
            if !rust.insert(field.as_str()) {
                return Err(format!(
                    "{}:{line}: a second entry for the field {field} of {path}",
                    t.file
                ));
            }
            if !proof.insert(name.as_str()) {
                return Err(format!(
                    "{}:{line}: a second field of {path} with the proof-side name {name}",
                    t.file
                ));
            }
        }
        // The section gives the order of the Lean structure, so it lists every field.
        if let Some(f) = fields.iter().find(|f| !rust.contains(f.as_str())) {
            return Err(format!(
                "{}:{}: the section of {path} lists no entry for its field {f}: a section lists every field",
                t.file, sec.line
            ));
        }
    }
    for (path, sec) in &t.sections {
        if path.split("::").next() == Some(krate) && !found.contains(path.as_str()) {
            return Err(format!(
                "{}:{}: the crate {krate} has no struct {path}",
                t.file, sec.line
            ));
        }
    }
    Ok(())
}

/// The Lean name of field `f`: its proof-side name when the table lists it, else its Rust name.
pub fn name(tcx: TyCtxt<'_>, f: &ty::FieldDef) -> Res<String> {
    Ok(crate::emit::field_ident(
        &proof_side(tcx, f)?.unwrap_or_else(|| f.name.to_string()),
    ))
}

/// The proof-side name of field `f` when the table lists it under another Lean name than its
/// Rust one.
pub fn renamed(tcx: TyCtxt<'_>, f: &ty::FieldDef) -> Res<Option<String>> {
    let rust = crate::emit::field_ident(f.name.as_str());
    Ok(proof_side(tcx, f)?.filter(|n| crate::emit::field_ident(n) != rust))
}

/// Whether the table lists struct `def`.
pub fn listed(tcx: TyCtxt<'_>, def: DefId) -> Res<bool> {
    let t = table()?;
    Ok(!t.sections.is_empty() && section_of(tcx, t, def)?.is_some())
}

/// The fields of struct `def` in the order of its Lean structure: the order of its section when
/// the table lists it, else the order of the Rust declaration. A constructor takes its
/// arguments in this order.
pub fn lean_order(tcx: TyCtxt<'_>, def: DefId) -> Res<Vec<FieldIdx>> {
    let fields = &tcx.adt_def(def).non_enum_variant().fields;
    let t = table()?;
    let Some((path, sec)) = (if t.sections.is_empty() {
        None
    } else {
        section_of(tcx, t, def)?
    }) else {
        return Ok(fields.indices().collect());
    };
    let order: Vec<FieldIdx> = sec
        .entries
        .iter()
        .filter_map(|(_, r, _)| {
            fields
                .iter_enumerated()
                .find(|(_, f)| f.name.as_str() == r)
                .map(|(i, _)| i)
        })
        .collect();
    if order.len() != fields.len() {
        return Err(format!(
            "{}:{}: the section of {path} does not list each field once",
            t.file, sec.line
        ));
    }
    Ok(order)
}

/// Arguments in the order of the Rust fields of struct `def`, put in the order of its Lean
/// structure.
pub fn in_lean_order<T: Clone>(tcx: TyCtxt<'_>, def: DefId, args: &[T]) -> Res<Vec<T>> {
    let order = lean_order(tcx, def)?;
    if order.len() != args.len() {
        return Err(format!(
            "a constructor of {} with {} arguments for {} fields",
            tcx.def_path_str(def),
            args.len(),
            order.len()
        ));
    }
    Ok(order.iter().map(|i| args[i.as_usize()].clone()).collect())
}

/// The proof-side name of field `f` when the table lists it.
fn proof_side(tcx: TyCtxt<'_>, f: &ty::FieldDef) -> Res<Option<String>> {
    let t = table()?;
    if t.sections.is_empty() {
        return Ok(None);
    }
    let owner = tcx.parent(f.did);
    let rust = f.name.as_str();
    Ok(section_of(tcx, t, owner)?
        .and_then(|(_, s)| s.entries.iter().find(|(_, r, _)| r == rust))
        .map(|(name, _, _)| name.clone()))
}
