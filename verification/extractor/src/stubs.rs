//! Generated declarations for external items that have no hand model.
//!
//! Extracted code must build before every item it names has a model. For each such item
//! this module writes a declaration with the exact shape the extracted code expects and no
//! behaviour: an opaque constant for a function, an opaque type, a class with its
//! associated types, an instance for an impl of another crate. A data type whose
//! constructors or fields extracted code uses is copied from its real definition instead.
//!
//! The declarations follow the same conventions as hand models (DESIGN.md section 4), read
//! from the declared Rust signature, so a hand model can replace a stub without touching
//! extracted code. A name that a hand model or an imported extracted crate already defines
//! gets no stub.

use crate::config::CrateConfig;
use std::{collections::BTreeSet, path::Path};

/// What the hand models declare.
#[derive(Default)]
pub struct Models {
    /// Every declared name, and every name of an imported extracted crate.
    pub names: BTreeSet<String>,
    /// Fields of each hand-written class: name, and whether it has a default value.
    pub classes: std::collections::BTreeMap<String, Vec<(String, bool)>>,
    /// Hand-written classes whose header takes an instance of another class, as IndexMut
    /// takes Index. An instance of such a class has to follow the instance it needs.
    pub dependent_classes: BTreeSet<String>,
    /// The type parameters whose destructors a hand-written function takes as instance
    /// binders ([core.marker.Destruct T] or [d : core.marker.Destruct T]), by the function's
    /// full name.
    pub def_destructs: std::collections::BTreeMap<String, Vec<String>>,
    /// The explicit parameters of a hand-written function that take a callable without state
    /// (Std/FnState.lean Callable), by position and the function's full name: the model runs
    /// the drop of that callable where Rust drops it.
    pub def_callables: std::collections::BTreeMap<String, Vec<usize>>,
    /// The destructor binders of a hand-written function at a type that is no type parameter
    /// ([fd : core.marker.Destruct (Unit → M Unit)]), as written, by the function's full name.
    /// No call binds them: a call of such a function is a hard error (discards.rs dropped).
    pub def_other_destructs: std::collections::BTreeMap<String, Vec<String>>,
    /// The instance binders of a hand-written function whose class stands for no Rust trait
    /// ([Commonware.Std.IntoItems I T]), by the function's full name, with the namespaces open
    /// where it is declared. Lean's search picks their instances (open_destructs).
    pub def_open_binders: std::collections::BTreeMap<String, Vec<(String, Vec<String>)>>,
    /// The destructors that a hand-written function runs through those instances, by its full
    /// name (open_destructs).
    pub def_open_destructs: std::collections::BTreeMap<String, Vec<OpenDrop>>,
    /// The type parameters whose output's destructor a hand-written function takes as an
    /// instance binder ([core.marker.Destruct (Commonware.Std.Awaitable.Output F)]), by the
    /// function's full name.
    pub def_output_destructs: std::collections::BTreeMap<String, Vec<String>>,
    /// The type parameters that a hand-written function takes as the class of the bound
    /// I: IntoIterator<Item = T> ([core.iter.traits.collect.IntoIterator.Pinned I T]), by the
    /// function's full name.
    pub def_pins: std::collections::BTreeMap<String, Vec<String>>,
    /// The types whose size a hand-written function takes as instance binders
    /// ([Commonware.Std.MemSize T]), as written, by the function's full name. Each call binds
    /// them to rustc's sizes (exact.rs sized_args).
    pub def_sizes: std::collections::BTreeMap<String, Vec<String>>,
    /// Heads of the hand-written instances, with their type variables replaced by _.
    pub instances: BTreeSet<String>,
    /// The hand-written instances as declared, in order (overlap.rs reads their heads).
    pub hand_heads: Vec<HandHead>,
    /// The heads among them of the instances declared with low priority, and of those declared
    /// with default priority (one head can have both).
    pub low_instances: BTreeSet<String>,
    pub default_instances: BTreeSet<String>,
    /// The hand-model module that declares each name written directly in Lean.
    pub written: std::collections::BTreeMap<String, String>,
    /// Heads of the instances that imported extracted crates define, in the same form.
    pub imported_instances: BTreeSet<String>,
    /// Names of the functions that imported extracted crates define from their Rust body.
    pub imported_funs: BTreeSet<String>,
    /// Names of the data types that imported extracted crates define from their Rust
    /// definition.
    pub imported_types: BTreeSet<String>,
    /// The instance binders of their functions by Lean name, and of the instances of their
    /// impls by impl key (xreqs.rs).
    pub imported_fn_reqs: std::collections::BTreeMap<String, Vec<String>>,
    /// The default bodies of the imported crates that take the size of Self.
    pub imported_sized: std::collections::BTreeSet<String>,
    /// The types whose sizes the functions of imported extracted crates take as binders, by
    /// Lean name (reqs.txt).
    pub imported_sizes: std::collections::BTreeMap<String, Vec<String>>,
    pub imported_impl_reqs: std::collections::BTreeMap<String, Vec<String>>,
    pub imported_drop_reqs: std::collections::BTreeMap<String, Vec<String>>,
    /// The type parameters that the Cell instance of each of their data types asks a Cell
    /// instance of, as generic indices (cells.rs).
    pub imported_cells: std::collections::BTreeMap<String, Vec<u32>>,
    /// The type parameters whose Cell instances their functions take as binders, and those of
    /// the destructors of their data types, as generic indices (cells.rs keep).
    pub imported_keeps: std::collections::BTreeMap<String, Vec<u32>>,
    pub imported_drop_keeps: std::collections::BTreeMap<String, Vec<u32>>,
    /// Their data types whose destructor stays uninterpreted (unknown_drops).
    pub imported_unknown_drops: BTreeSet<String>,
    /// Their roots whose callable has state, with the index of that parameter.
    pub imported_lends: std::collections::BTreeMap<String, usize>,
    /// Their lent givers, with the parameters whose callable takes lent over its &mut
    /// arguments (fnstate.rs arg_lent_params).
    pub imported_arg_lents: std::collections::BTreeMap<String, Vec<usize>>,
    /// Their functions with callable type parameters whose Lean type is the plain function
    /// (discards.rs plain_callables), with those parameters.
    pub imported_plain: std::collections::BTreeMap<String, Vec<u32>>,
    /// Fields of each class that an imported extracted crate generates, as in classes. A
    /// crate that needs an instance of such a class declares it with these fields.
    pub imported_classes: std::collections::BTreeMap<String, Vec<(String, bool)>>,
    /// The instances the imported extracted crates wrote for impls (overlap.rs).
    pub imported_insts: Vec<crate::overlap::Inst>,
    /// The abbreviations of the hand models and of the Core modules they import.
    pub abbrevs: crate::overlap::Abbrevs,
}

/// A destructor that a hand-written function runs through an instance of a class that stands
/// for no Rust trait: of its type parameter param, or of the associated type assoc of param by
/// the class class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenDrop {
    pub param: String,
    pub assoc: Option<(String, String)>,
}

/// A hand-written instance: its full name when it declares one, its head with its type
/// variables numbered (overlap::parse), how many variables it has, and its priority.
#[derive(Clone, Debug)]
pub struct HandHead {
    pub name: Option<String>,
    pub head: crate::overlap::Term,
    /// The instance binders, over the variables of the head.
    pub binders: Vec<crate::overlap::Term>,
    pub vars: usize,
    pub low: bool,
    /// The namespaces open where it is declared, outermost first: its head names a constant
    /// relative to them (qualify_heads).
    pub spaces: Vec<String>,
}

/// Writes every constant of the hand heads by its full name. Inside namespace N, Lean reads a
/// name C as N.C when N.C is declared, trying the innermost namespace first, else as C. A
/// dotted namespace opens each of its prefixes: inside A.B, C may be A.B.C or A.C.
pub fn qualify_heads(models: &mut Models) {
    fn qualify(t: &mut crate::overlap::Term, spaces: &[String], names: &BTreeSet<String>) {
        if let crate::overlap::Term::App(f, args) = t {
            for n in (1..=spaces.len()).rev() {
                let full = format!("{}.{f}", spaces[..n].join("."));
                if names.contains(&full) {
                    *f = full;
                    break;
                }
            }
            args.iter_mut().for_each(|a| qualify(a, spaces, names));
        }
    }
    let names = models.names.clone();
    for h in models
        .hand_heads
        .iter_mut()
        .filter(|h| !h.spaces.is_empty())
    {
        let spaces: Vec<String> = h
            .spaces
            .iter()
            .flat_map(|s| s.split('.'))
            .map(str::to_string)
            .collect();
        qualify(&mut h.head, &spaces, &names);
        h.binders
            .iter_mut()
            .for_each(|b| qualify(b, &spaces, &names));
    }
}

/// The text of each instance binder [..] at the top level of a declaration header, without a
/// name the binder may give it.
/// The types of the explicit binders of a declaration header, one per name, in order:
/// (a b : T) gives T twice. The binders end at the first ':' outside every bracket.
fn explicit_binders(header: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0usize, None);
    for (i, c) in header.char_indices() {
        match c {
            ':' if depth == 0 => break,
            '(' if depth == 0 => {
                depth = 1;
                start = Some(i + 1);
            }
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                if let (0, ')', Some(s)) = (depth, c, start) {
                    if let Some((names, t)) = header[s..i].split_once(" : ") {
                        for _ in names.split_whitespace() {
                            out.push(t.trim().to_string());
                        }
                    }
                    start = None;
                }
            }
            _ => {}
        }
    }
    out
}

fn brackets(header: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0usize, None);
    for (i, c) in header.char_indices() {
        match c {
            '[' if depth == 0 => {
                depth = 1;
                start = Some(i + 1);
            }
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                if let (0, ']', Some(s)) = (depth, c, start) {
                    let text = header[s..i].trim();
                    out.push(text.split_once(" : ").map_or(text, |(_, t)| t).to_string());
                    start = None;
                }
            }
            _ => {}
        }
    }
    out
}

/// The destructors that each hand-written function runs through an instance binder of a class
/// that stands for no Rust trait. Lean's search picks the instance at the call, and the
/// binders [core.marker.Destruct X] of every instance of that class are left to the call,
/// which binds each by name (discards.rs). X is a variable of the instance head, or an
/// associated type of one, at a position where the function's binder has its type parameter:
///
/// ```text
///  def Extend.extend {Self T I} [Extend Self T] [IntoItems I T]
///  instance (priority := low) {I T} [Iterator I] [TypeEq ..] [Destruct I] : IntoItems I T
///    -> the destructor of I
///  def Iterator.filter {Self} [Iterator Self] [ItemDrop Self]
///  instance (priority := low) {I} [Iterator I] [Destruct (Iterator.Item I)] : ItemDrop I
///    -> the destructor of Self::Item, by the class Iterator
/// ```
///
/// Every instance counts, also one that Lean does not pick at a given call: a destructor bound
/// there and not used changes nothing, one missing fails to elaborate under the guard.
fn open_destructs(models: &mut Models) {
    use crate::overlap::Term;
    let names = &models.names;
    let qualify = |f: &str, spaces: &[String]| -> String {
        let spaces: Vec<&str> = spaces.iter().flat_map(|s| s.split('.')).collect();
        (1..=spaces.len())
            .rev()
            .map(|n| format!("{}.{f}", spaces[..n].join(".")))
            .find(|full| names.contains(full))
            .unwrap_or_else(|| f.to_string())
    };
    let mut out: std::collections::BTreeMap<String, Vec<OpenDrop>> = Default::default();
    for (def, binders) in &models.def_open_binders {
        for (text, spaces) in binders {
            let Term::App(class, args) =
                crate::overlap::parse(text, &mut crate::overlap::Vars::new(&[]))
            else {
                continue;
            };
            let class = qualify(&class, spaces);
            if crate::guard::rust_class(&class) || class == "Commonware.Std.TypeEq" {
                continue;
            }
            for h in models.hand_heads.iter() {
                let Term::App(hclass, hargs) = &h.head else {
                    continue;
                };
                if *hclass != class {
                    continue;
                }
                for b in &h.binders {
                    let Term::App(bclass, bargs) = b else {
                        continue;
                    };
                    if bclass != "core.marker.Destruct" || bargs.len() != 1 {
                        continue;
                    }
                    let (var, assoc) = match &bargs[0] {
                        Term::Var(v) => (*v, None),
                        Term::App(proj, inner) => match inner.as_slice() {
                            [Term::Var(v)] => match proj.rsplit_once('.') {
                                Some((c, a)) => (*v, Some((c.to_string(), a.to_string()))),
                                None => continue,
                            },
                            _ => continue,
                        },
                    };
                    let Some(k) = hargs.iter().position(|a| *a == Term::Var(var)) else {
                        continue;
                    };
                    let Some(Term::App(param, none)) = args.get(k) else {
                        continue;
                    };
                    if !none.is_empty() {
                        continue;
                    }
                    let drop = OpenDrop {
                        param: param.clone(),
                        assoc,
                    };
                    let list = out.entry(def.clone()).or_default();
                    if !list.contains(&drop) {
                        list.push(drop);
                    }
                }
            }
        }
    }
    models.def_open_destructs = out;
}

/// The explicit parameters and the body of an abbreviation, from the text after its name.
/// None when a binder is implicit or an instance, so that uses do not name all parameters.
fn abbrev_parts(after: &str) -> Option<(Vec<String>, String)> {
    let mut params = Vec::new();
    let mut rest = after.trim_start();
    while let Some(inner) = rest.strip_prefix('(') {
        let close = inner.find(')')?;
        let (names, _) = inner[..close].split_once(':')?;
        params.extend(names.split_whitespace().map(str::to_string));
        rest = inner[close + 1..].trim_start();
    }
    if rest.starts_with(|c: char| "{[\u{2983}".contains(c)) {
        return None;
    }
    let (_, body) = rest.split_once(":=")?;
    Some((params, body.trim().to_string()))
}

/// An instance head with the given variable names replaced by _, so that heads which differ
/// only in the names of their type variables compare equal.
pub fn head_shape(head: &str, vars: &[String]) -> String {
    let mut out = String::new();
    let mut word = String::new();
    for c in head.chars().chain([' ']) {
        if c.is_alphanumeric() || c == '_' || c == '.' || c == '\u{27}' {
            word.push(c);
            continue;
        }
        out.push_str(if vars.contains(&word) { "_" } else { &word });
        word.clear();
        if !c.is_whitespace() || !out.ends_with(' ') {
            out.push(c);
        }
    }
    out.trim().to_string()
}

/// Names, class fields and instance heads declared in a Lean source text. Tracks namespace
/// blocks.
pub fn scan_lean(text: &str, models: &mut Models) {
    const KINDS: &[&str] = &[
        "def",
        "opaque",
        "structure",
        "inductive",
        "class",
        "abbrev",
        "axiom",
    ];
    const MODIFIERS: &[&str] = &["private", "protected", "noncomputable", "unsafe", "partial"];
    let into = &mut models.names;
    let mut spaces: Vec<String> = Vec::new();
    // The class whose fields are being read.
    let mut class: Option<String> = None;
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if let (Some(c), Some(field)) = (&class, line.strip_prefix("  ")) {
            let fields = models.classes.entry(c.clone()).or_default();
            if field.starts_with(' ') {
                // A continuation line of the field above, where its default can start.
                if let Some(last) = fields.last_mut().filter(|_| field.contains(":=")) {
                    last.1 = true;
                }
            } else if let Some((name, _)) =
                field.split_once(" : ").filter(|(n, _)| !n.contains(' '))
            {
                fields.push((name.to_string(), field.contains(":=")));
            }
            continue;
        }
        class = None;
        if let Some(rest) = line.strip_prefix("instance") {
            // The head runs from the last top-level colon to where or :=, maybe on later lines.
            // A priority comes first and is not part of it.
            let priority = rest.trim_start().strip_prefix("(priority");
            let low =
                priority.is_some_and(|p| p.split(')').next().is_some_and(|p| p.contains("low")));
            let rest = match priority {
                Some(after) => after.split_once(')').map_or("", |(_, tail)| tail),
                None => rest,
            };
            let mut full = rest.to_string();
            while !full.contains(" where") && !full.contains(":=") {
                let Some(next) = lines.next() else { break };
                full.push(' ');
                full.push_str(next.trim());
            }
            let full = full
                .split(" where")
                .next()
                .unwrap_or("")
                .split(":=")
                .next()
                .unwrap_or("")
                .to_string();
            let mut vars = Vec::new();
            for group in full.split('{').skip(1) {
                let inside = group.split('}').next().unwrap_or("");
                vars.extend(
                    inside
                        .split(':')
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .map(str::to_string),
                );
            }
            // Binders end at the last colon that is outside brackets.
            let mut depth = 0;
            let mut cut = 0;
            for (i, c) in full.char_indices() {
                match c {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth -= 1,
                    ':' if depth == 0 => cut = i + 1,
                    _ => {}
                }
            }
            // A name comes first: a word before the binders and the colon.
            let name = full
                .trim_start()
                .split(|c: char| c.is_whitespace() || "{[(:".contains(c))
                .next()
                .filter(|w| !w.is_empty())
                .map(|w| {
                    let w = w.trim_start_matches("_root_.");
                    let mut path = spaces.clone();
                    path.push(w.to_string());
                    if full.trim_start().starts_with("_root_.") {
                        w.to_string()
                    } else {
                        path.join(".")
                    }
                });
            let mut numbered = crate::overlap::Vars::new(&vars);
            let term = crate::overlap::parse(&full[cut..], &mut numbered);
            // Each [..] before the colon, without a name the binder may give it.
            let mut binders = Vec::new();
            let (mut depth, mut start) = (0usize, None);
            for (i, c) in full[..cut].char_indices() {
                match c {
                    '[' if depth == 0 => {
                        depth = 1;
                        start = Some(i + 1);
                    }
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 && c == ']' {
                            if let Some(s) = start.take() {
                                let text = full[s..i].trim();
                                let text = text.split_once(" : ").map_or(text, |(_, t)| t);
                                binders.push(crate::overlap::parse(text, &mut numbered));
                            }
                        }
                    }
                    _ => {}
                }
            }
            models.hand_heads.push(HandHead {
                name,
                head: term,
                binders,
                vars: numbered.count(),
                low,
                spaces: spaces.clone(),
            });
            let head = head_shape(&full[cut..], &vars);
            if low {
                models.low_instances.insert(head.clone());
            } else {
                models.default_instances.insert(head.clone());
            }
            models.instances.insert(head);
            continue;
        }
        let mut words = line.split_whitespace().peekable();
        while words
            .peek()
            .is_some_and(|w| MODIFIERS.contains(w) || w.starts_with("@["))
        {
            words.next();
        }
        let (Some(kind), Some(rest)) = (words.next(), words.next()) else {
            continue;
        };
        if !line.starts_with(char::is_alphabetic) && !line.starts_with('@') {
            // Declarations start in column 0. Indented text is a body or a comment.
            continue;
        }
        if kind == "namespace" {
            spaces.push(rest.to_string());
        } else if kind == "end" && spaces.last().map(String::as_str) == Some(rest) {
            spaces.pop();
        } else if KINDS.contains(&kind) {
            let end = rest
                .find(|c: char| "({[:".contains(c))
                .unwrap_or(rest.len());
            let name = rest[..end].trim_start_matches("_root_.");
            let mut full = spaces.clone();
            full.push(name.to_string());
            let full = full.join(".");
            if kind == "abbrev" || (kind == "def" && line.contains("@[reducible")) {
                // The body can start on the next line.
                let start = line.find(rest).unwrap_or(0) + end;
                let mut after = line[start..].to_string();
                if after.trim_end().ends_with(":=") {
                    if let Some(next) = lines.peek().filter(|l| l.starts_with(' ')) {
                        after.push(' ');
                        after.push_str(next.trim());
                    }
                }
                models.abbrevs.insert(full.clone(), abbrev_parts(&after));
            }
            if kind == "def" {
                // The header goes on over indented lines up to its :=.
                let mut header = line.to_string();
                for next in lines.clone().take_while(|l| l.starts_with(' ')) {
                    if header.contains(":=") {
                        break;
                    }
                    header.push(' ');
                    header.push_str(next.trim());
                }
                let header = header.split(":=").next().unwrap_or("");
                // Each destructor binder, named or not (brackets drops the name).
                let ident =
                    |p: &str| !p.is_empty() && p.chars().all(|c| c.is_alphanumeric() || c == '_');
                let destructs: Vec<String> = brackets(header)
                    .into_iter()
                    .filter_map(|b| {
                        b.strip_prefix("core.marker.Destruct ")
                            .map(|t| t.trim().to_string())
                    })
                    .collect();
                let output = |t: &str| {
                    t.strip_prefix("(Commonware.Std.Awaitable.Output ")
                        .and_then(|r| r.strip_suffix(')'))
                        .map(|p| p.trim().to_string())
                        .filter(|p| ident(p))
                };
                let params: Vec<String> = destructs.iter().filter(|t| ident(t)).cloned().collect();
                if !params.is_empty() {
                    models.def_destructs.insert(full.clone(), params);
                }
                let outputs: Vec<String> = destructs.iter().filter_map(|t| output(t)).collect();
                if !outputs.is_empty() {
                    models.def_output_destructs.insert(full.clone(), outputs);
                }
                let others: Vec<String> = destructs
                    .iter()
                    .filter(|t| !ident(t) && output(t).is_none())
                    .cloned()
                    .collect();
                if !others.is_empty() {
                    models.def_other_destructs.insert(full.clone(), others);
                }
                let pins: Vec<String> = header
                    .split("core.iter.traits.collect.IntoIterator.Pinned ")
                    .skip(1)
                    .filter_map(|rest| rest.split_whitespace().next().map(str::to_string))
                    .filter(|p| p.chars().all(|c| c.is_alphanumeric() || c == '_'))
                    .collect();
                if !pins.is_empty() {
                    models.def_pins.insert(full.clone(), pins);
                }
                let sizes: Vec<String> = brackets(header)
                    .into_iter()
                    .filter_map(|b| {
                        b.split_once(' ')
                            .filter(|(class, _)| *class == "MemSize" || class.ends_with(".MemSize"))
                            .map(|(_, t)| t.trim().to_string())
                    })
                    .collect();
                if !sizes.is_empty() {
                    models.def_sizes.insert(full.clone(), sizes);
                }
                let open: Vec<(String, Vec<String>)> = brackets(header)
                    .into_iter()
                    .map(|b| (b, spaces.clone()))
                    .collect();
                if !open.is_empty() {
                    models.def_open_binders.insert(full.clone(), open);
                }
                // The explicit parameters that take a callable without state, whose drop the
                // model runs where Rust drops it (fnstate.rs callable_ty).
                let start = line.find(rest).unwrap_or(0) + end;
                let callables: Vec<usize> = explicit_binders(&header[start.min(header.len())..])
                    .iter()
                    .enumerate()
                    .filter(|(_, t)| {
                        crate::fnstate::is_callable_text(t)
                            || t.starts_with(&format!("{} ", crate::fnstate::CALLABLE))
                    })
                    .map(|(i, _)| i)
                    .collect();
                if !callables.is_empty() {
                    models.def_callables.insert(full.clone(), callables);
                }
            }
            if kind == "class" {
                models.classes.entry(full.clone()).or_default();
                // The header goes on over indented lines up to its where.
                let mut header = line.to_string();
                for next in lines.clone().take_while(|l| l.starts_with(' ')) {
                    if header.contains(" where") {
                        break;
                    }
                    header.push_str(next);
                }
                if header.split(" where").next().unwrap_or("").contains('[') {
                    models.dependent_classes.insert(full.clone());
                }
                class = Some(full.clone());
            }
            into.insert(full);
        }
    }
}

/// Every name that needs no stub: declared by a hand model under the models directory, or
/// by a module of an extracted crate that this crate imports. Importing Types gives the
/// names of names.txt. Importing Decls adds names-decls.txt, and Funs adds names-funs.txt.
pub fn provided_names(cfg: &CrateConfig, out: &Path) -> Result<Models, String> {
    // Core defines Result itself (DESIGN.md section 4.3), and Poll with its map, the result of
    // a poll (Core/Conc.lean).
    let mut models = Models::default();
    models.names.insert("core.result.Result".to_string());
    models.names.insert("core.task.poll.Poll".to_string());
    models.names.insert("core.task.poll.Poll.map".to_string());
    if let Some(dir) = std::env::var_os("COMMONWARE_EXTRACT_MODELS") {
        // Only the hand models this crate's output imports count: the Std prelude, the Std
        // modules named under imports, and what those import in turn. The directory is
        // <lean root>/Commonware/Std.
        let root = Path::new(&dir)
            .ancestors()
            .nth(2)
            .ok_or("models directory has no lean root")?
            .to_path_buf();
        let mut todo: Vec<String> = vec!["Commonware.Std.Prelude".to_string()];
        // A models directory without a module of the memory switches (the test models) has no
        // names of it to count.
        let exists = |m: &str| {
            root.join(m.replace('.', "/"))
                .with_extension("lean")
                .exists()
        };
        todo.extend(
            cfg.memory_imports()
                .into_iter()
                .filter(|m| exists(m))
                .map(String::from),
        );
        todo.extend(
            cfg.imports
                .iter()
                .chain(&cfg.type_imports)
                .filter(|m| m.starts_with("Commonware.Std."))
                .cloned(),
        );
        // The hand models that the imported extracted crates import reach this crate's output
        // through them, so Lean's search sees their instances here too. Their imports are those
        // of their Stubs.lean, the first of their files.
        let mut crates: Vec<String> = cfg
            .imports
            .iter()
            .filter_map(|m| {
                m.strip_prefix("Commonware.Extracted.")?
                    .split_once('.')
                    .map(|(k, _)| k.to_string())
            })
            .collect();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        while let Some(k) = crates.pop() {
            if !visited.insert(k.clone()) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(out.join(&k).join("Stubs.lean")) else {
                continue;
            };
            for l in text.lines() {
                if let Some(m) = l.strip_prefix("import Commonware.Std.") {
                    todo.push(format!("Commonware.Std.{}", m.trim()));
                } else if let Some((k2, _)) = l
                    .strip_prefix("import Commonware.Extracted.")
                    .and_then(|r| r.split_once('.'))
                {
                    crates.push(k2.to_string());
                }
            }
        }
        let mut seen: BTreeSet<String> = BTreeSet::new();
        // Core modules the hand models import. Only their abbreviations count: instance
        // resolution unfolds them (overlap.rs).
        let mut core: Vec<String> = Vec::new();
        while let Some(module) = todo.pop() {
            if !seen.insert(module.clone()) {
                continue;
            }
            let path = root.join(module.replace('.', "/")).with_extension("lean");
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            todo.extend(
                text.lines()
                    .filter_map(|l| l.strip_prefix("import Commonware.Std."))
                    .map(|m| format!("Commonware.Std.{}", m.trim())),
            );
            core.extend(
                text.lines()
                    .filter_map(|l| l.strip_prefix("import Commonware.Core."))
                    .map(|m| format!("Commonware.Core.{}", m.trim())),
            );
            let known = models.names.clone();
            scan_lean(&text, &mut models);
            let short = module
                .strip_prefix("Commonware.")
                .unwrap_or(&module)
                .replace('.', "/");
            for name in models.names.difference(&known) {
                models.written.insert(name.clone(), format!("{short}.lean"));
            }
        }
        while let Some(module) = core.pop() {
            let path = root.join(module.replace('.', "/")).with_extension("lean");
            if !seen.insert(module) || !path.exists() {
                continue;
            }
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            core.extend(
                text.lines()
                    .filter_map(|l| l.strip_prefix("import Commonware.Core."))
                    .map(|m| format!("Commonware.Core.{}", m.trim())),
            );
            let mut scratch = Models::default();
            scan_lean(&text, &mut scratch);
            for (name, parts) in scratch.abbrevs {
                models.abbrevs.entry(name).or_insert(parts);
            }
        }
    }
    for module in &cfg.imports {
        // Commonware.Extracted.<crate>.<file> names an extracted crate.
        let Some(rest) = module.strip_prefix("Commonware.Extracted.") else {
            continue;
        };
        let Some((krate, file)) = rest.split_once('.') else {
            continue;
        };
        let lists: &[&str] = match file {
            "Funs" => &["names.txt", "names-decls.txt", "names-funs.txt"],
            "Decls" => &["names.txt", "names-decls.txt"],
            _ => &["names.txt"],
        };
        for list in lists {
            let path = out.join(krate).join(list);
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}. Extract {krate} first", path.display()))?;
            models
                .names
                .extend(crate::provenance::list_lines(&text).map(str::to_string));
            if *list == "names-funs.txt" {
                models
                    .imported_funs
                    .extend(crate::provenance::list_lines(&text).map(str::to_string));
            }
        }
        // The classes that crate generates, with their fields.
        for file in ["Stubs.lean", "Decls.lean"] {
            let path = out.join(krate).join(file);
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}. Extract {krate} first", path.display()))?;
            let mut scratch = Models::default();
            scan_lean(&text, &mut scratch);
            models.imported_classes.extend(scratch.classes);
            models.dependent_classes.extend(scratch.dependent_classes);
        }
        // The data types that crate extracts. Their Lean definitions can have instance
        // binders, which a crate that names the type has to supply.
        let path = out.join(krate).join("types.txt");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("read {}: {e}. Extract {krate} first", path.display()))?;
        models
            .imported_types
            .extend(crate::provenance::list_lines(&text).map(str::to_string));
        if file == "Funs" {
            // The instances of the extracted impls of that crate.
            let path = out.join(krate).join("instances.txt");
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}. Extract {krate} first", path.display()))?;
            models
                .imported_instances
                .extend(crate::provenance::list_lines(&text).map(str::to_string));
            let path = out.join(krate).join("instance-terms.txt");
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}. Extract {krate} first", path.display()))?;
            models.imported_insts.extend(
                crate::provenance::list_lines(&text).filter_map(crate::overlap::Inst::parse_line),
            );
            // What each definition and instance of that crate asks of its user.
            let path = out.join(krate).join("reqs.txt");
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}. Extract {krate} first", path.display()))?;
            for line in crate::provenance::list_lines(&text) {
                let mut parts = line.split('\t');
                let (Some(kind), Some(key)) = (parts.next(), parts.next()) else {
                    continue;
                };
                let reqs: Vec<String> = parts.map(str::to_string).collect();
                match kind {
                    "fn" => models.imported_fn_reqs.insert(key.to_string(), reqs),
                    "drop" => models.imported_drop_reqs.insert(key.to_string(), reqs),
                    "sized" => {
                        models.imported_sized.insert(key.to_string());
                        None
                    }
                    "size" => models.imported_sizes.insert(key.to_string(), reqs),
                    "cell" | "keep" | "dropkeep" => {
                        let params = reqs
                            .iter()
                            .map(|i| i.parse::<u32>())
                            .collect::<Result<Vec<u32>, _>>();
                        let params = params.map_err(|e| {
                            format!("{}: the {kind} line of {key}: {e}", path.display())
                        })?;
                        let map = match kind {
                            "cell" => &mut models.imported_cells,
                            "keep" => &mut models.imported_keeps,
                            _ => &mut models.imported_drop_keeps,
                        };
                        map.insert(key.to_string(), params);
                        None
                    }
                    "unknown_drop" => {
                        models.imported_unknown_drops.insert(key.to_string());
                        None
                    }
                    "lend" => {
                        let index = match reqs[..] {
                            [ref i] => i.parse::<usize>().map_err(|e| {
                                format!("{}: the lend line of {key}: {e}", path.display())
                            })?,
                            _ => {
                                return Err(format!(
                                    "{}: the lend line of {key} names no single parameter",
                                    path.display()
                                ));
                            }
                        };
                        models.imported_lends.insert(key.to_string(), index);
                        None
                    }
                    "arglent" => {
                        let params = reqs
                            .iter()
                            .map(|i| i.parse::<usize>())
                            .collect::<Result<Vec<usize>, _>>();
                        let params = params.map_err(|e| {
                            format!("{}: the arglent line of {key}: {e}", path.display())
                        })?;
                        models.imported_arg_lents.insert(key.to_string(), params);
                        None
                    }
                    "plain" => {
                        let params = reqs
                            .iter()
                            .map(|i| i.parse::<u32>())
                            .collect::<Result<Vec<u32>, _>>();
                        let params = params.map_err(|e| {
                            format!("{}: the plain line of {key}: {e}", path.display())
                        })?;
                        models.imported_plain.insert(key.to_string(), params);
                        None
                    }
                    _ => models.imported_impl_reqs.insert(key.to_string(), reqs),
                };
            }
        }
    }
    qualify_heads(&mut models);
    open_destructs(&mut models);
    Ok(models)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_finds_declarations_and_namespaces() {
        let text = "namespace a.b\nopaque f {T : Type} : T\n  def inner := 1\nend a.b\ndef c.d'mut(x : Nat) := x\n@[simp] theorem t : True := trivial\nstructure S where\n";
        let mut models = Models::default();
        scan_lean(text, &mut models);
        let got: Vec<&str> = models.names.iter().map(String::as_str).collect();
        assert_eq!(got, vec!["S", "a.b.f", "c.d'mut"]);
    }

    #[test]
    fn scan_finds_class_fields_and_instance_heads() {
        let text = "class C (Self : Type) where\n  Out : Type\n  get : Self → Out\n  ne : Self → Bool := fun _ => true\n  two : Self →\n      Out :=\n    get\n  req : Self →\n      Bool\n\ninstance {T E : Type} [X T] :\n    C (R T E) where\n  Out := T\n";
        let mut models = Models::default();
        scan_lean(text, &mut models);
        let fields = vec![
            ("Out".to_string(), false),
            ("get".to_string(), false),
            ("ne".to_string(), true),
            ("two".to_string(), true),
            ("req".to_string(), false),
        ];
        assert_eq!(models.classes.get("C"), Some(&fields));
        assert!(models.instances.contains("C (R _ _)"));
        assert_eq!(
            head_shape("C (R A B)", &["A".to_string(), "B".to_string()]),
            "C (R _ _)"
        );
    }

    #[test]
    fn scan_skips_the_priority_of_an_instance() {
        let text = "instance (priority := low) {T : Type} [X T] : C T where
  Out := T
";
        let mut models = Models::default();
        scan_lean(text, &mut models);
        assert!(models.instances.contains("C _"));
    }

    #[test]
    fn open_destructs_follow_the_instances_of_a_class_of_no_rust_trait() {
        let text = "namespace Commonware.Std
class IntoItems (C : Type) (T : Type) where
  items : C → List T
instance (priority := low) {I T : Type} [core.iter.traits.iterator.Iterator I]
    [core.marker.Destruct I] : IntoItems I T where
  items _ := []
instance {T : Type} : IntoItems (Array T) T where
  items a := a.toList
class ItemDrop (I : Type) where
  drop_item : I → Unit
instance (priority := low) instItemDropOwned {I : Type}
    [core.marker.Destruct (core.iter.traits.iterator.Iterator.Item I)] : ItemDrop I :=
  ⟨fun _ => ()⟩
end Commonware.Std
def core.iter.traits.collect.Extend.extend {Self T I : Type} [core.iter.traits.collect.Extend Self T]
    [Commonware.Std.IntoItems I T] (self : Self) (iter : I) : M (Unit × Self) := sorry
def core.iter.traits.iterator.Iterator.filter {Self : Type} [core.iter.traits.iterator.Iterator Self]
    [Commonware.Std.ItemDrop Self] (self : Self) : M Self := sorry
def f {T : Type} [core.marker.Destruct T] (x : T) : M Unit := sorry
";
        let mut models = Models::default();
        scan_lean(text, &mut models);
        qualify_heads(&mut models);
        open_destructs(&mut models);
        let extend = models
            .def_open_destructs
            .get("core.iter.traits.collect.Extend.extend");
        assert_eq!(
            extend,
            Some(&vec![OpenDrop {
                param: "I".into(),
                assoc: None
            }])
        );
        let filter = models
            .def_open_destructs
            .get("core.iter.traits.iterator.Iterator.filter");
        let item = Some((
            "core.iter.traits.iterator.Iterator".to_string(),
            "Item".to_string(),
        ));
        assert_eq!(
            filter,
            Some(&vec![OpenDrop {
                param: "Self".into(),
                assoc: item
            }])
        );
        // A binder of a Rust class is no such binder: f's destructor is a def_destructs entry.
        assert_eq!(models.def_open_destructs.get("f"), None);
        assert_eq!(models.def_destructs.get("f"), Some(&vec!["T".to_string()]));
    }
}
