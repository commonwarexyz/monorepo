//! The table of rustc's own drop elaboration that session 1 (drops_table.rs) writes to
//! DIR/<crate>.drops, read back for the extraction (drops_gen.rs): per body its flag sets, the
//! elaborated tree of each built drop and the drop path of each yield.
//!
//! ```text
//!  B key                       a body, by its def path
//!  N blocks locals             the counts of its built MIR
//!  S b i:f=v .. | f=v ..       flag sets of built block b: before built statement i, then
//!                              after its terminator
//!  D b place steps             the elaborated drop that ends built block b
//!  Y b y,y,..                  the drop path of the yield that ends built block b
//!  W b c,c,..                  the cleanup chain of the unwind edge of built block b
//!  C c place steps             the elaborated drop that ends cleanup block c
//!  M c place src               cleanup block c moves src into place
//! ```
//!
//! The lines R, A, X and Q (references, aliases, explicit drops, locals without drop glue) and
//! U (a body whose elaboration constant evaluation consumed) carry facts about the body.

use crate::ir::*;
use rustc_middle::mir::{Place, PlaceElem};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// One step of an elaborated drop (drops_table.rs).
#[derive(Clone, Debug)]
pub(crate) enum Step {
    Drop(String),
    Free,
    Set(u32, bool),
    Flag(u32, Vec<Step>, Vec<Step>),
    /// A variant test of a place: each arm with its variants, None for the other variants.
    Variant(String, Vec<(Option<Vec<u32>>, Vec<Step>)>),
}

#[derive(Default, Clone)]
pub(crate) struct Table {
    pub(crate) blocks: usize,
    pub(crate) locals: usize,
    /// Flag sets of a built block: each before a built statement, then those after its
    /// terminator.
    pub(crate) sets: BTreeMap<usize, (Vec<(usize, u32, bool)>, Vec<(u32, bool)>)>,
    pub(crate) drops: BTreeMap<usize, (String, Vec<Step>)>,
    pub(crate) yields: BTreeMap<usize, Vec<usize>>,
    /// The cleanup chain of the unwind edge of a built call, drop or assert.
    pub(crate) unwinds: BTreeMap<usize, Vec<usize>>,
    /// The elaborated drop of each cleanup block, which runs while a panic unwinds.
    pub(crate) cleanups: BTreeMap<usize, (String, Vec<Step>)>,
    /// The moves of each cleanup block, in order: the place, then what moves into it.
    pub(crate) moves: BTreeMap<usize, Vec<(String, String)>>,
    refs: BTreeMap<u32, String>,
    /// Reference locals assigned once, to the value of another reference.
    aliases: BTreeMap<u32, String>,
    /// Built blocks that end in a call of core::mem::drop, with the place it moves in.
    pub(crate) explicit: BTreeMap<usize, String>,
    /// Locals whose type, with its opaque types revealed, has no drop glue.
    pub(crate) no_glue: BTreeSet<u32>,
    /// Set when the compiler consumed the body's elaborated MIR before session 1 could check
    /// its own elaboration against it (a constant that constant evaluation needed).
    pub(crate) unchecked: bool,
}

thread_local! {
    static TABLES: std::cell::RefCell<Option<(String, HashMap<String, Table>)>> = const { std::cell::RefCell::new(None) };
}

fn next<'s>(toks: &[&'s str], i: &mut usize) -> Result<&'s str, String> {
    let v = toks.get(*i).copied().ok_or("a short drop tree")?;
    *i += 1;
    Ok(v)
}

fn parse_steps(toks: &[&str], i: &mut usize) -> Result<Vec<Step>, String> {
    let mut out = Vec::new();
    while *i < toks.len() && toks[*i] != "}" {
        let t = next(toks, i)?;
        match t {
            "d" => out.push(Step::Drop(next(toks, i)?.to_string())),
            "c" => out.push(Step::Free),
            "s" => {
                let f = next(toks, i)?.parse().map_err(|_| "a flag")?;
                out.push(Step::Set(f, next(toks, i)? == "1"));
            }
            "f" => {
                let f = next(toks, i)?.parse().map_err(|_| "a flag")?;
                let a = parse_arm(toks, i)?;
                let b = parse_arm(toks, i)?;
                out.push(Step::Flag(f, a, b));
            }
            "v" => {
                let place = next(toks, i)?.to_string();
                let n: usize = next(toks, i)?.parse().map_err(|_| "an arm count")?;
                let mut arms = Vec::new();
                for _ in 0..n {
                    let vs = next(toks, i)?;
                    let vs = if vs == "*" {
                        None
                    } else {
                        Some(
                            vs.split(',')
                                .map(|v| v.parse().map_err(|_| "a variant"))
                                .collect::<Result<Vec<u32>, _>>()?,
                        )
                    };
                    arms.push((vs, parse_arm(toks, i)?));
                }
                out.push(Step::Variant(place, arms));
            }
            other => return Err(format!("a drop tree holds {other}")),
        }
    }
    Ok(out)
}

fn parse_arm(toks: &[&str], i: &mut usize) -> Result<Vec<Step>, String> {
    if toks.get(*i) != Some(&"{") {
        return Err("a drop tree arm without a brace".into());
    }
    *i += 1;
    let steps = parse_steps(toks, i)?;
    if toks.get(*i) != Some(&"}") {
        return Err("a drop tree arm without its end".into());
    }
    *i += 1;
    Ok(steps)
}

fn sets_of(s: &str) -> Result<Vec<(u32, bool)>, String> {
    s.split_whitespace()
        .map(|kv| {
            let (k, v) = kv.split_once('=').ok_or("a flag set")?;
            Ok((k.parse().map_err(|_| "a flag")?, v == "1"))
        })
        .collect()
}

fn load(dir: &str, krate: &str) -> Result<HashMap<String, Table>, String> {
    let path = format!("{dir}/{krate}.drops");
    let text =
        std::fs::read_to_string(&path).map_err(|e| format!("drops check: read {path}: {e}"))?;
    let mut out: HashMap<String, Table> = HashMap::new();
    let mut cur: Option<String> = None;
    for line in text.lines() {
        let (kind, rest) = line.split_once(' ').unwrap_or((line, ""));
        if kind == "B" {
            cur = Some(rest.to_string());
            out.insert(rest.to_string(), Table::default());
            continue;
        }
        let t = cur
            .as_ref()
            .and_then(|k| out.get_mut(k))
            .ok_or("drops check: a table line before its body")?;
        let mut it = rest.splitn(2, ' ');
        let first = it.next().unwrap_or("");
        let tail = it.next().unwrap_or("");
        let num = |s: &str| -> Result<usize, String> {
            s.parse()
                .map_err(|_| format!("drops check: a bad number in {line}"))
        };
        match kind {
            "N" => {
                t.blocks = num(first)?;
                t.locals = num(tail)?;
            }
            "S" => {
                let (before, after) = tail.split_once('|').unwrap_or((tail, ""));
                let mut at = Vec::new();
                for kv in before.split_whitespace() {
                    let (i, set) = kv
                        .split_once(':')
                        .ok_or("drops check: a flag set without its statement")?;
                    let (f, v) = sets_of(set)?[0];
                    at.push((num(i)?, f, v));
                }
                t.sets.insert(num(first)?, (at, sets_of(after)?));
            }
            "D" | "C" => {
                let (place, tree) = tail.split_once(' ').unwrap_or((tail, ""));
                let toks: Vec<&str> = tree.split_whitespace().collect();
                let mut i = 0;
                let steps = parse_steps(&toks, &mut i)?;
                if i != toks.len() {
                    return Err(format!("drops check: a bad drop tree in {line}"));
                }
                let map = if kind == "D" {
                    &mut t.drops
                } else {
                    &mut t.cleanups
                };
                map.insert(num(first)?, (place.to_string(), steps));
            }
            "Y" | "W" => {
                let path = tail
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(num)
                    .collect::<Result<Vec<_>, _>>()?;
                let map = if kind == "Y" {
                    &mut t.yields
                } else {
                    &mut t.unwinds
                };
                map.insert(num(first)?, path);
            }
            "R" => {
                t.refs.insert(num(first)? as u32, tail.to_string());
            }
            "M" => {
                let (place, src) = tail
                    .split_once(' ')
                    .ok_or_else(|| format!("drops check: a bad move in {line}"))?;
                t.moves
                    .entry(num(first)?)
                    .or_default()
                    .push((place.to_string(), src.to_string()));
            }
            "X" => {
                t.explicit.insert(num(first)?, tail.to_string());
            }
            "A" => {
                t.aliases.insert(num(first)? as u32, tail.to_string());
            }
            "Q" => {
                t.no_glue.insert(num(first)? as u32);
            }
            "U" => t.unchecked = true,
            other => return Err(format!("drops check: a table line of kind {other}")),
        }
    }
    Ok(out)
}

/// A place as the table writes it: local, then * for a deref, .i for a field, @v for a variant,
/// [l] for an index by local l. A capture local of a closure or coroutine body is the field of
/// the environment it stands for.
pub(crate) fn canon(body: &Body<'_>, p: &Place<'_>) -> String {
    let mut s = match body.caps.iter().position(|c| *c == p.local) {
        Some(i) => format!("1.{i}"),
        None => format!("{}", p.local.as_u32()),
    };
    for e in p.projection.iter() {
        match e {
            PlaceElem::Deref => s.push('*'),
            PlaceElem::Field(f, _) => s.push_str(&format!(".{}", f.as_u32())),
            PlaceElem::Downcast(_, v) => s.push_str(&format!("@{}", v.as_u32())),
            PlaceElem::Index(l) if !body.caps.contains(&l) => {
                s.push_str(&format!("[{}]", l.as_u32()))
            }
            _ => s.push('?'),
        }
    }
    s
}

impl Table {
    /// The place key with each reference local that the table knows to stand for another
    /// reference (A) or to borrow another place (R) replaced by it, so a write through a
    /// reborrow of a capture or a parameter names that capture or parameter.
    ///
    /// ```text
    ///  A 3 1.0    _3 = copy _1.0        3*.0 -> 1.0*.0
    ///  R 7 4*     _7 = &mut (*_4)       7*.1 -> 4*.1
    /// ```
    pub(crate) fn through_refs(&self, key: &str) -> String {
        let mut k = key.to_string();
        for _ in 0..16 {
            let digits: String = k.chars().take_while(|c| c.is_ascii_digit()).collect();
            let Ok(l) = digits.parse::<u32>() else { break };
            let rest = k[digits.len()..].to_string();
            if let Some(a) = self.aliases.get(&l) {
                k = format!("{a}{rest}");
            } else if let (Some(r), Some(after)) = (self.refs.get(&l), rest.strip_prefix('*')) {
                k = format!("{r}{after}");
            } else {
                break;
            }
        }
        k
    }
}

/// True when a names a part of b or b itself: b, then a projection.
pub(crate) fn within(a: &str, b: &str) -> bool {
    a == b
        || (a.starts_with(b) && matches!(a.as_bytes()[b.len()], b'.' | b'*' | b'@' | b'[' | b'?'))
}

/// Where an IR block came from: its built block, the first built statement it holds, and the
/// built statement its part ends before (None: to the end of the built block, with its drop).
pub(crate) type Origin = Option<(usize, usize, Option<usize>)>;

/// The table of body key in DIR/<crate>.drops, read once per crate and directory.
pub(crate) fn table_of(dir: &str, krate: &str, key: &str) -> Res<Option<Table>> {
    TABLES.with(|t| -> Res<Option<Table>> {
        let mut t = t.borrow_mut();
        if t.as_ref().is_none_or(|(d, _)| d != dir) {
            *t = Some((dir.to_string(), load(dir, krate)?));
        }
        Ok(t.as_ref().and_then(|(_, m)| m.get(key)).cloned())
    })
}
