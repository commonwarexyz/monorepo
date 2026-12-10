//! The instance of every call, by name: the instance of the impl rustc chose.
//!
//! The type translation is not injective: Vec<u8> and &[u8] are both Array U8 once
//! alloc.vec.Vec unfolds, and Box<S> is S. Two instances whose heads unify that way are one
//! candidate set for Lean's search, which would take one of them whichever impl Rust chose. So
//! generated code passes every instance of a Rust trait itself, and the generated files hide
//! every other one from the search (guard.rs, Core/ExtractedGuard.lean):
//!
//! ```text
//!  impl From<&[u8]> for B      instance N0 : From B (Array U8)
//!  impl From<Vec<u8>> for B    instance N1 : From B (alloc.vec.Vec U8 Global)
//!  B::from(slice)              From.from (Self := B) (T := Array U8) (self := N0) s
//!  make::<B>(vec), X: From<..> (letI : From B (Vec U8 Global) := N1; make (X := B)) v
//!
//!  N0, N1: the writing crate's namespace, then the impl's key in French quotes
//! ```
//!
//! Every instance generated for an impl, here or in an imported crate, has a name. A hand
//! model has the name its row of NAMED gives, and a stub of an impl of another crate the name
//! of the impl. Heads are read here as terms to tell which goals meet in Lean. An associated
//! type and any text the parser does not read stand for any type.

use crate::cx::Cx;
use rustc_hir::def_id::DefId;
use rustc_span::Span;
use std::collections::{BTreeMap, BTreeSet};

/// A type or class application. Var(i) is a variable of one instance.
#[derive(Clone, Debug, PartialEq)]
pub enum Term {
    Var(usize),
    App(String, Vec<Term>),
}

/// An abbreviation of the hand models: its explicit parameters and its body text. None when
/// its binders are not all explicit, so it is not unfolded and stands for any type.
pub type Abbrevs = BTreeMap<String, Option<(Vec<String>, String)>>;

/// One instance for one impl.
#[derive(Clone, Debug)]
pub struct Inst {
    /// The impl's identity, the same in every crate and on every machine: its crate's name and
    /// its def path, for example commonware_codec::varint::{impl#3}.
    pub key: String,
    /// The Lean name of an instance that clashes, which each use passes by name.
    pub name: Option<String>,
    /// Declared with low priority: a stub of an impl of another crate, below the hand models.
    pub low: bool,
    /// The impl as rustc prints it.
    pub what: String,
    pub head: Term,
    pub binders: Vec<Term>,
}

impl Inst {
    /// The line of instance-terms.txt.
    pub fn line(&self) -> String {
        let name = self.name.as_deref().unwrap_or("-");
        let priority = if self.low { "low" } else { "default" };
        let mut out = format!(
            "{}\t{name}\t{priority}\t{}\t{}",
            self.key,
            self.what,
            show(&self.head)
        );
        for b in &self.binders {
            out.push('\t');
            out.push_str(&show(b));
        }
        out
    }

    /// Reads a line of instance-terms.txt.
    pub fn parse_line(line: &str) -> Option<Inst> {
        let mut parts = line.split('\t');
        let (key, name, priority, what) =
            (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
        let name = (name != "-").then(|| name.to_string());
        let low = priority == "low";
        let mut vars = Vars::new(&[]);
        let head = parse(parts.next()?, &mut vars);
        let binders = parts.map(|b| parse(b, &mut vars)).collect();
        Some(Inst {
            key: key.to_string(),
            name,
            low,
            what: what.to_string(),
            head,
            binders,
        })
    }
}

/// Prints a term so that parse reads it back. A variable is ?i.
pub fn show(t: &Term) -> String {
    match t {
        Term::Var(i) => format!("?{i}"),
        Term::App(f, args) if args.is_empty() => f.clone(),
        Term::App(f, args) if (f == "\u{2192}" || f == "\u{d7}") && args.len() == 2 => {
            format!("({} {f} {})", show(&args[0]), show(&args[1]))
        }
        Term::App(f, args) => format!(
            "({f} {})",
            args.iter().map(show).collect::<Vec<_>>().join(" ")
        ),
    }
}

/// The variables of one instance: named ones, and fresh ones for every _ and unread part.
pub struct Vars {
    names: Vec<String>,
    fresh: usize,
}

impl Vars {
    pub fn new(names: &[String]) -> Vars {
        Vars {
            names: names.to_vec(),
            fresh: names.len(),
        }
    }
    /// How many variables the terms read so far use.
    pub fn count(&self) -> usize {
        self.fresh
    }
    fn fresh(&mut self) -> Term {
        self.fresh += 1;
        Term::Var(self.fresh - 1)
    }
}

#[derive(Clone, PartialEq, Debug)]
enum Tok {
    Open,
    Close,
    Arrow,
    Times,
    Colon,
    Word(String),
}

fn tokens(text: &str) -> Option<Vec<Tok>> {
    let mut out = Vec::new();
    let mut word = String::new();
    for c in text.chars().chain([' ']) {
        if c.is_alphanumeric() || "_.'?".contains(c) {
            word.push(c);
            continue;
        }
        if !word.is_empty() {
            out.push(Tok::Word(std::mem::take(&mut word)));
        }
        match c {
            '(' => out.push(Tok::Open),
            ')' => out.push(Tok::Close),
            '\u{2192}' => out.push(Tok::Arrow),
            '\u{d7}' => out.push(Tok::Times),
            ':' => out.push(Tok::Colon),
            c if c.is_whitespace() => {}
            _ => return None,
        }
    }
    Some(out)
}

/// Parses a head, a binder or a type. Text it cannot read is a fresh variable.
pub fn parse(text: &str, vars: &mut Vars) -> Term {
    let Some(toks) = tokens(text) else {
        return vars.fresh();
    };
    let mut pos = 0;
    match expr(&toks, &mut pos, vars) {
        Some(t) if pos == toks.len() => t,
        _ => vars.fresh(),
    }
}

// expr := prod (-> expr)?   prod := app (x prod)?   app := atom atom*
fn expr(toks: &[Tok], pos: &mut usize, vars: &mut Vars) -> Option<Term> {
    let left = prod(toks, pos, vars)?;
    if toks.get(*pos) == Some(&Tok::Arrow) {
        *pos += 1;
        let right = expr(toks, pos, vars)?;
        return Some(Term::App("\u{2192}".into(), vec![left, right]));
    }
    Some(left)
}

fn prod(toks: &[Tok], pos: &mut usize, vars: &mut Vars) -> Option<Term> {
    let left = app(toks, pos, vars)?;
    if toks.get(*pos) == Some(&Tok::Times) {
        *pos += 1;
        let right = prod(toks, pos, vars)?;
        return Some(Term::App("\u{d7}".into(), vec![left, right]));
    }
    Some(left)
}

fn app(toks: &[Tok], pos: &mut usize, vars: &mut Vars) -> Option<Term> {
    let head = atom(toks, pos, vars)?;
    let mut args = Vec::new();
    while matches!(toks.get(*pos), Some(Tok::Open | Tok::Word(_))) {
        args.push(atom(toks, pos, vars)?);
    }
    match head {
        _ if args.is_empty() => Some(head),
        Term::App(f, inner) if inner.is_empty() => Some(Term::App(f, args)),
        // A variable or a parenthesised term applied to arguments: any type.
        _ => Some(vars.fresh()),
    }
}

fn atom(toks: &[Tok], pos: &mut usize, vars: &mut Vars) -> Option<Term> {
    match toks.get(*pos)? {
        Tok::Open => {
            *pos += 1;
            let t = expr(toks, pos, vars)?;
            // A numeral with its type, (2 : Usize), is the numeral.
            if toks.get(*pos) == Some(&Tok::Colon) {
                *pos += 1;
                expr(toks, pos, vars)?;
            }
            (toks.get(*pos) == Some(&Tok::Close)).then(|| *pos += 1)?;
            Some(t)
        }
        Tok::Word(w) => {
            *pos += 1;
            // _root_.N names N from inside a namespace.
            let w = w
                .strip_prefix("_root_.")
                .map(str::to_string)
                .unwrap_or_else(|| w.clone());
            let w = &w;
            if w == "_" {
                return Some(vars.fresh());
            }
            if let Some(i) = w.strip_prefix('?').and_then(|n| n.parse::<usize>().ok()) {
                vars.fresh = vars.fresh.max(i + 1);
                return Some(Term::Var(i));
            }
            if let Some(i) = vars.names.iter().position(|n| n == w) {
                return Some(Term::Var(i));
            }
            Some(Term::App(w.clone(), Vec::new()))
        }
        _ => None,
    }
}

/// What instance heads are read with.
pub struct World<'a> {
    pub abbrevs: &'a Abbrevs,
    /// Names of classes: Class.Assoc applied to types is an associated type.
    pub classes: &'a BTreeSet<String>,
    /// Type parameters of the declaration read. An associated type of one of them is stuck
    /// for Lean, so it is itself. Any other associated type stands for any type.
    pub rigid: &'a [String],
}

impl World<'_> {
    /// Unfolds abbreviations and replaces associated types by fresh variables, everywhere.
    fn norm(&self, t: &Term, vars: &mut Vars, depth: usize) -> Term {
        let Term::App(f, args) = t else {
            return t.clone();
        };
        if depth > 32 {
            return vars.fresh();
        }
        let args: Vec<Term> = args.iter().map(|a| self.norm(a, vars, depth + 1)).collect();
        // A class whose name extends another class's name (IntoIterator.Ref) is a class.
        if !self.classes.contains(f)
            && f.rsplit_once('.')
                .is_some_and(|(class, _)| self.classes.contains(class))
        {
            return if args.iter().any(|a| mentions(a, self.rigid)) {
                Term::App(f.clone(), args)
            } else {
                vars.fresh()
            };
        }
        match self.abbrevs.get(f) {
            None => Term::App(f.clone(), args),
            Some(Some((params, body))) if args.len() >= params.len() => {
                // The body's variables are the parameters, then fresh ones for its unread parts.
                let mut local = Vars::new(params);
                let body = parse(body, &mut local);
                let base = vars.fresh;
                vars.fresh += local.fresh;
                let mut sub: Vec<Term> = args[..params.len()].to_vec();
                sub.extend((params.len()..local.fresh).map(|i| Term::Var(base + i)));
                let mut out = subst(&body, &sub);
                if args.len() > params.len() {
                    match &mut out {
                        Term::App(_, more) => more.extend(args[params.len()..].iter().cloned()),
                        Term::Var(_) => return vars.fresh(),
                    }
                }
                self.norm(&out, vars, depth + 1)
            }
            Some(_) => vars.fresh(),
        }
    }

    /// A term with its variables moved up by the given offset, normalised. Fresh variables
    /// start at fresh.
    fn renamed(&self, t: &Term, by: usize, fresh: &mut usize) -> Term {
        let mut vars = Vars {
            names: Vec::new(),
            fresh: *fresh,
        };
        let out = self.norm(&shift(t, by), &mut vars, 0);
        *fresh = vars.fresh;
        out
    }
}

fn subst(t: &Term, sub: &[Term]) -> Term {
    match t {
        Term::Var(i) => sub[*i].clone(),
        Term::App(f, args) => Term::App(f.clone(), args.iter().map(|a| subst(a, sub)).collect()),
    }
}

fn shift(t: &Term, by: usize) -> Term {
    match t {
        Term::Var(i) => Term::Var(i + by),
        Term::App(f, args) => Term::App(f.clone(), args.iter().map(|a| shift(a, by)).collect()),
    }
}

fn constants(t: &Term, out: &mut Vec<String>) {
    if let Term::App(f, args) = t {
        out.push(f.clone());
        args.iter().for_each(|a| constants(a, out));
    }
}

fn mentions(t: &Term, names: &[String]) -> bool {
    match t {
        Term::Var(_) => false,
        Term::App(f, args) => names.contains(f) || args.iter().any(|a| mentions(a, names)),
    }
}

fn class_of(t: &Term) -> Option<&str> {
    match t {
        Term::App(f, _) => Some(f),
        Term::Var(_) => None,
    }
}

/// A substitution, grown by unification.
#[derive(Clone, Default)]
struct Subst(BTreeMap<usize, Term>);

impl Subst {
    fn walk(&self, t: &Term) -> Term {
        match t {
            Term::Var(i) => match self.0.get(i) {
                Some(u) => self.walk(u),
                None => t.clone(),
            },
            _ => t.clone(),
        }
    }

    fn occurs(&self, v: usize, t: &Term) -> bool {
        match self.walk(t) {
            Term::Var(i) => i == v,
            Term::App(_, args) => args.iter().any(|a| self.occurs(v, a)),
        }
    }

    /// First-order unification. After false the substitution is not to be used.
    fn unify(&mut self, a: &Term, b: &Term) -> bool {
        match (self.walk(a), self.walk(b)) {
            (Term::Var(i), Term::Var(j)) if i == j => true,
            (Term::Var(i), t) | (t, Term::Var(i)) => {
                if self.occurs(i, &t) {
                    return false;
                }
                self.0.insert(i, t);
                true
            }
            (Term::App(f, xs), Term::App(g, ys)) => {
                f == g && xs.len() == ys.len() && xs.iter().zip(&ys).all(|(x, y)| self.unify(x, y))
            }
        }
    }
}

/// The identity of an impl, the same in every crate and on every machine. A def path hash
/// depends on how cargo was invoked (the path of the checkout enters it), so the key is the
/// def path itself: the crate's name, then each segment with its index.
pub fn key_of(cx: &Cx<'_, '_>, imp: DefId) -> String {
    format!(
        "{}{}",
        cx.tcx.crate_name(imp.krate),
        cx.tcx.def_path(imp).to_string_no_crate_verbose()
    )
}

/// tr with every opaque result type of a generated function replaced by the type rustc gives
/// it, which Lean infers from the generated body: a letI names its goal in full.
pub fn revealed<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tr: rustc_middle::ty::TraitRef<'tcx>,
) -> rustc_middle::ty::TraitRef<'tcx> {
    use rustc_middle::ty::TypeFoldable;
    let mut folder = rustc_middle::ty::BottomUpFolder {
        tcx: cx.tcx,
        ty_op: |t| crate::drops::hidden_type(cx, t).ok().flatten().unwrap_or(t),
        lt_op: |r| r,
        ct_op: |c| c,
    };
    tr.fold_with(&mut folder)
}

/// The name of the instance this crate generates for its impl imp (resolve).
pub fn local_instance_name(cx: &Cx<'_, '_>, imp: DefId) -> String {
    format!(
        "{}.\u{ab}{}\u{bb}",
        cx.tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE),
        key_of(cx, imp)
    )
}

// Text that stands for a choice made once every instance of the crate is known (resolve):
// \u{1}, an index, then the kind of the entry it indexes.
const DECL: char = '\u{2}';
const CALL: char = '\u{3}';
const OPEN: char = '\u{5}';
const CLOSE: char = '\u{6}';

fn mark(kind: char, n: usize) -> String {
    format!("\u{1}{n}{kind}")
}

/// Registers an instance this crate writes for an impl: its head and binders as written,
/// with the impl's type parameters named by vars. The result stands for the keyword that
/// declares it, followed by its name when it clashes.
pub fn register(
    cx: &Cx<'_, '_>,
    imp: DefId,
    keyword: &'static str,
    head: &str,
    vars: &[String],
    binders: &[String],
) -> String {
    let mut v = Vars::new(vars);
    let head = parse(head, &mut v);
    let binders = binders.iter().map(|b| parse(b, &mut v)).collect();
    let (key, what) = (key_of(cx, imp), cx.tcx.def_path_str(imp));
    let mut insts = cx.overlap_insts.borrow_mut();
    let low = keyword.contains("priority := low");
    insts.push((
        imp,
        Inst {
            key,
            name: None,
            low,
            what,
            head,
            binders,
        },
        keyword,
    ));
    mark(DECL, insts.len() - 1)
}

/// A call of a trait method at the impl rustc chose (call).
pub struct InstCall<'tcx> {
    pub span: Span,
    pub imp: DefId,
    pub tr: rustc_middle::ty::TraitRef<'tcx>,
    /// The method is a field of the class, which takes the instance as self.
    pub by_field: bool,
    /// The Rust path of the body that makes the call.
    pub at: String,
}

/// What a letI around the head of a call binds.
#[derive(Clone, Debug, PartialEq)]
pub enum Bound {
    /// A term known where the call is written: a hand model, a destructor.
    Text(String),
    /// The instance of a use, chosen once every instance of the crate is known (lean_use).
    Use(usize),
    /// The instance of the call itself when no (self := N) passes it (call).
    Call(usize),
    /// The instance of the class of a bound (emit_fn::pin_class) that the generated instance of
    /// a use's impl gives, N.bound (lean_use).
    Bound(usize),
}

/// One instance that the head of a call binds with letI.
#[derive(Clone)]
pub struct Bind<'tcx> {
    /// The goal that rustc resolved.
    pub goal: rustc_middle::ty::TraitRef<'tcx>,
    /// The Lean goal, or None when it is translated once the files are assembled (late_goal).
    pub text: Option<String>,
    pub inst: Bound,
    /// How many instances above it take it as an argument: a deeper one is bound outside, so
    /// the instances above it find it.
    pub depth: usize,
    pub span: Span,
}

/// The instances the head of one call binds, and the goals of the call that a binder of the
/// definition gives, which no letI may meet.
pub struct HeadGroup<'tcx> {
    pub binds: Vec<Bind<'tcx>>,
    pub binder_goals: Vec<rustc_middle::ty::TraitRef<'tcx>>,
    /// The bounds in scope at the call (Cx::env). A late goal is written under them, so a type
    /// parameter that they make a future is Future T there, as in the definition.
    pub env: crate::cx::Env<'tcx>,
}

/// Registers the instances the head of a call binds. The result is the text before and after
/// the head, which resolve replaces by the letI terms and their closing parentheses.
pub fn group<'tcx>(
    cx: &Cx<'_, 'tcx>,
    binds: Vec<Bind<'tcx>>,
    binder_goals: Vec<rustc_middle::ty::TraitRef<'tcx>>,
) -> (String, String) {
    let mut groups = cx.head_groups.borrow_mut();
    groups.push(HeadGroup {
        binds,
        binder_goals,
        env: cx.env.borrow().clone(),
    });
    (mark(OPEN, groups.len() - 1), mark(CLOSE, groups.len() - 1))
}

/// The application of the hand instance named inst to the instance below, when inst forwards:
/// its head is its only binder, as for impl BufMut for &mut T at the Lean goal BufMut T.
///
/// ```text
///  rustc chose                   clause below            letI
///  <&mut IoBufMut as BufMut>     IoBufMut: BufMut        (@instBufMutRefMut _ IoBufMut's instance)
/// ```
///
/// With below empty, the prefix of every such application. None for any other instance, and
/// for an application of inst itself, which does not forward twice.
fn forwarder_over(cx: &Cx<'_, '_>, inst: &str, below: &str) -> Option<String> {
    let h = cx
        .hand_heads
        .iter()
        .find(|h| h.name.as_deref() == Some(inst))?;
    if h.binders.len() != 1 || h.binders[0] != h.head {
        return None;
    }
    let prefix = format!("(@{inst} {}", "_ ".repeat(h.vars));
    if below.is_empty() {
        return Some(prefix);
    }
    if below.starts_with(&prefix) {
        return None;
    }
    Some(format!("{prefix}{below})"))
}

/// Hand instances whose every field is that of the instance below them: impl Buf for &mut T,
/// whose deref_forward_buf! forwards each method of the class (Std/BytesAdapters.lean). Applied
/// to an instance of the chain they stand for it. Over a binder of the definition or an instance
/// that Lean's search gives, that one stands for both, so the call binds nothing (resolve).
const IDENTITY_FORWARDERS: &[&str] = &["bytes.buf.buf_impl.instBufRefMut"];

/// A use of an instance that a letI binds once every instance is known (lean_use).
pub struct InstUse<'tcx> {
    pub span: Span,
    pub imp: DefId,
    pub tr: rustc_middle::ty::TraitRef<'tcx>,
    pub at: String,
}

/// A call of a method of the class at the instance of imp, which rustc chose for goal. The
/// result follows the method's name and its named arguments: (self := N) when the method is a
/// field of the class (by_field) and the instance generated for the impl is N. Otherwise the
/// head of the call binds the instance (Bound::Call with the returned index).
pub fn call<'tcx>(
    cx: &Cx<'_, 'tcx>,
    span: Span,
    imp: DefId,
    tr: rustc_middle::ty::TraitRef<'tcx>,
    by_field: bool,
) -> (String, usize) {
    let at = cx.current.borrow().clone();
    let mut calls = cx.inst_calls.borrow_mut();
    calls.push(InstCall {
        span,
        imp,
        tr,
        by_field,
        at,
    });
    (mark(CALL, calls.len() - 1), calls.len() - 1)
}

/// A use of the instance of imp, which rustc chose for goal: a binder of a callee or of another
/// instance, which the head of the call binds (Bound::Use with the returned index).
pub fn lean_use<'tcx>(
    cx: &Cx<'_, 'tcx>,
    span: Span,
    imp: DefId,
    tr: rustc_middle::ty::TraitRef<'tcx>,
) -> usize {
    let at = cx.current.borrow().clone();
    let mut uses = cx.inst_uses.borrow_mut();
    uses.push(InstUse { span, imp, tr, at });
    uses.len() - 1
}

/// True for the clone of a reference: core's impl Clone for &T, the only impl of Clone at a
/// reference type (coherence). It copies the reference. A reference is its referent in Lean,
/// so the goal is the goal of the referent's own Clone, whose instance clones the referent:
///
/// ```text
///  rustc chose            Lean goal                Lean's search finds
///  <&IoBuf as Clone>      Clone IoBuf              the instance of impl Clone for IoBuf
///  <&Arc<D> as Clone>     Clone (Arc D)            Arc.clone, which counts a reference
/// ```
///
/// So a use of it never goes to Lean's search: the head of the call binds the goal to
/// core.clone.Clone.ofRef (Emit::callee_head).
pub fn copies_reference<'tcx>(cx: &Cx<'_, 'tcx>, goal: rustc_middle::ty::TraitRef<'tcx>) -> bool {
    Some(goal.def_id) == cx.tcx.lang_items().clone_trait()
        && matches!(goal.self_ty().kind(), rustc_middle::ty::Ref(..))
}

/// True for rustc's choice of an impl of IntoIterator for a reference: the impls of std for
/// &C, whose iterator borrows the elements of C. A reference is its referent in Lean, so the
/// goal is the goal of the impl by value, whose iterator owns the elements:
///
/// ```text
///  rustc chose                      Lean goal               Lean's search finds
///  <&Vec<T> as IntoIterator>        IntoIterator (Vec T)    the impl by value: vec::IntoIter
///  <&BTreeMap<K, V> as ..>          IntoIterator (BTreeMap  the impl by value, whose drop and
///                                   K V A)                  items drop entries
/// ```
///
/// So a use of it never goes to Lean's search: the head of the call binds the goal to the
/// model of the impl for &C (Emit::iterate_reference). An impl of the blanket kind, such as
/// impl<I: Iterator> IntoIterator for I at &mut J, is not one: its self type is no reference.
pub fn iterates_reference<'tcx>(
    cx: &Cx<'_, 'tcx>,
    imp: DefId,
    goal: rustc_middle::ty::TraitRef<'tcx>,
) -> bool {
    let tcx = cx.tcx;
    tcx.is_diagnostic_item(rustc_span::sym::IntoIterator, goal.def_id)
        && matches!(
            tcx.type_of(imp)
                .instantiate_identity()
                .skip_normalization()
                .kind(),
            rustc_middle::ty::Ref(..)
        )
}

/// The goal tr at the type rustc normalizes it to, when tr names the iterator or the item of
/// IntoIterator for a shared reference: a goal that the head of the call binds there, since
/// Lean does not reduce such a projection through the instance that Emit::iterate_reference
/// binds. None for any other goal.
pub fn through_reference<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: rustc_middle::ty::TypingEnv<'tcx>,
    tr: rustc_middle::ty::TraitRef<'tcx>,
) -> Option<rustc_middle::ty::TraitRef<'tcx>> {
    use rustc_middle::ty;
    let tcx = cx.tcx;
    let into = tcx.get_diagnostic_item(rustc_span::sym::IntoIterator)?;
    let through = tr.args.iter().flat_map(|a| a.walk()).filter_map(|a| a.as_type()).any(|t| match t.kind() {
        ty::Alias(_, alias) => matches!(alias.kind, ty::AliasTyKind::Projection { def_id } if tcx.parent(def_id) == into)
            && matches!(alias.self_ty().kind(), ty::Ref(_, _, ty::Mutability::Not)),
        _ => false,
    });
    if !through {
        return None;
    }
    let normal = tcx
        .try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(tr))
        .ok()?;
    (normal != tr).then_some(normal)
}

/// The associated type of the trait with this name.
pub fn assoc_of(tcx: rustc_middle::ty::TyCtxt<'_>, trait_id: DefId, name: &str) -> Option<DefId> {
    tcx.associated_items(trait_id)
        .in_definition_order()
        .find(|a| a.is_type() && a.name().as_str() == name)
        .map(|a| a.def_id)
}

/// True when Lean could take an instance of goal a for goal b: their terms unify once
/// abbreviations unfold. The constants of both are fixed types, and text the parser does not
/// read stands for any type.
pub fn goals_meet(cx: &Cx<'_, '_>, a: &str, b: &str) -> bool {
    let classes = cx.class_names.borrow().clone();
    let mut v = Vars::new(&[]);
    let (ta, tb) = (parse(a, &mut v), parse(b, &mut v));
    let mut names = Vec::new();
    constants(&ta, &mut names);
    constants(&tb, &mut names);
    let w = World {
        abbrevs: &cx.abbrevs,
        classes: &classes,
        rigid: &names,
    };
    let mut fresh = v.fresh;
    let (ga, gb) = (w.renamed(&ta, 0, &mut fresh), w.renamed(&tb, 0, &mut fresh));
    Subst::default().unify(&ga, &gb)
}

/// The Lean text of the goal of a use, translated once the files are assembled. None when it
/// names a type or class that no generated file and no hand model declares: generated code
/// cannot ask Lean for an instance at such a goal. What the translation records is undone, so
/// the files and lists already written stay as they are.
pub fn late_goal<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tr: rustc_middle::ty::TraitRef<'tcx>,
    span: Span,
) -> Option<String> {
    match quiet(cx, tr, span) {
        (Some(text), false) => Some(text),
        _ => None,
    }
}

/// True when tr has a Lean text. Nothing the translation records stays recorded, so a goal
/// that no Lean code asks for declares no class or type.
pub fn translates<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tr: rustc_middle::ty::TraitRef<'tcx>,
    span: Span,
) -> bool {
    quiet(cx, tr, span).0.is_some()
}

/// The Lean text of tr, None when it does not translate, with whether it names a type or class
/// that no generated file and no hand model declares. What the translation records is undone.
fn quiet<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tr: rustc_middle::ty::TraitRef<'tcx>,
    span: Span,
) -> (Option<String>, bool) {
    let externals = cx.externals.borrow().clone();
    let (traits, adts, queue, proj) = (
        cx.ext_traits.borrow().len(),
        cx.ext_adts.borrow().len(),
        cx.adt_queue.borrow().len(),
        cx.proj_reqs.borrow().len(),
    );
    let text = crate::assemble::instance_binder(cx, tr, span).ok();
    // A name the translation records for the first time counts only when no hand model and no
    // imported crate declares it: a name they declare can be the head of an instance.
    let unknown = cx
        .externals
        .borrow()
        .keys()
        .any(|k| !externals.contains_key(k) && !cx.provided.contains(k));
    let undeclared = |d: &DefId| cx.lean_name(*d).map_or(true, |n| !cx.provided.contains(&n));
    let new_traits = cx.ext_traits.borrow()[traits..].iter().any(undeclared);
    let new_adts = cx.ext_adts.borrow()[adts..].iter().any(undeclared);
    // A local type queued here is generated by nothing once the queue is undone below.
    let named = unknown || new_traits || new_adts || cx.adt_queue.borrow().len() != queue;
    *cx.externals.borrow_mut() = externals;
    cx.ext_traits.borrow_mut().truncate(traits);
    cx.ext_adts.borrow_mut().truncate(adts);
    let dropped: Vec<DefId> = cx.adt_queue.borrow_mut().drain(queue..).collect();
    for d in dropped {
        cx.adt_seen.borrow_mut().remove(&d);
    }
    cx.proj_reqs.borrow_mut().truncate(proj);
    (text, named)
}

/// True for a goal with a part that Lean infers, written _.
pub fn has_hole(goal: &str) -> bool {
    goal.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.' || c == '\''))
        .any(|w| w == "_")
}

/// Refuses two instance binders of one declaration whose heads unify: Lean tries the binders
/// of a declaration before any instance, the last one first, and would take one for the other.
/// The type parameters of the declaration, params, are fixed types there.
pub fn binders_apart(
    cx: &Cx<'_, '_>,
    binders: &[String],
    params: &[String],
    span: Span,
) -> crate::ir::Res<()> {
    let classes = cx.class_names.borrow();
    let w = World {
        abbrevs: &cx.abbrevs,
        classes: &classes,
        rigid: params,
    };
    let mut fresh = 0;
    let terms: Vec<Term> = binders
        .iter()
        .map(|b| {
            let mut v = Vars {
                names: Vec::new(),
                fresh,
            };
            let t = parse(b, &mut v);
            fresh = v.fresh;
            w.renamed(&t, 0, &mut fresh)
        })
        .collect();
    for (i, a) in terms.iter().enumerate() {
        for (j, b) in terms.iter().enumerate().skip(i + 1) {
            if class_of(a).is_some() && class_of(a) == class_of(b) && Subst::default().unify(a, b) {
                return cx.err(span, format!("the instance binders [{}] and [{}] unify once abbreviations unfold: Lean would take one for the other", binders[i], binders[j]));
            }
        }
    }
    Ok(())
}

/// The instance that stands for the impl rustc chose.
enum Target {
    /// An instance generated for the impl, here or in an imported crate, by its name.
    Named(String),
    /// An impl of another crate: a hand model, else the stub of low priority generated for
    /// it, with the names of such stubs.
    Hand(Vec<String>),
}

/// Names every instance of the crate, then replaces the marks in the texts of the crate: the
/// keyword of each instance, the instance of each call, and the instances the head of each
/// call binds. Lean's search decides no instance of a Rust trait in generated code
/// (Core/ExtractedGuard.lean hides every one of them there):
///
/// ```text
///  rustc chose                          generated code passes
///  an impl with a generated instance N  (self := N) at a method of the class, else letI G := N
///  an impl with a hand model H          letI G := H, by the row of NAMED for the impl
///  an impl with only a stub S           letI G := S
///  an impl of FORWARD                   nothing: its Lean goal is the goal of the impl it calls,
///                                       which is bound in its place (Emit::forwarded)
///  a where clause of the caller         nothing: the binder of the definition
///  the destructor of a type             letI G := its destructor by name (destructs.rs)
/// ```
///
/// A letI that a deeper instance takes as an argument is bound outside it. Two letI of one
/// call whose goals meet in Lean are an error, and so is a letI whose goal meets the goal of a
/// binder of the definition that the call uses. Any other choice is a hard error.
pub fn resolve<'tcx>(
    cx: &Cx<'_, 'tcx>,
    krate: &str,
    texts: [&str; 5],
) -> crate::ir::Res<[String; 5]> {
    let imported = &cx.imported_insts;
    for (_, inst, _) in cx.overlap_insts.borrow_mut().iter_mut() {
        inst.name = Some(format!("{krate}.\u{ab}{}\u{bb}", inst.key));
    }
    let local = cx.overlap_insts.borrow();
    let all = || local.iter().map(|(_, i, _)| i).chain(imported.iter());
    let target = |imp: DefId| -> crate::ir::Res<Target> {
        let key = key_of(cx, imp);
        let own: Vec<&Inst> = all().filter(|i| i.key == key).collect();
        if let Some(unnamed) = own.iter().find(|i| i.name.is_none()) {
            return Err(format!(
                "the instance of {} that an imported crate wrote has no name: extract that crate again",
                unnamed.what
            ));
        }
        let names = |low: bool| {
            own.iter()
                .filter(move |i| i.low == low)
                .filter_map(|i| i.name.clone())
        };
        match names(false).next() {
            Some(name) => Ok(Target::Named(name)),
            None => Ok(Target::Hand(names(true).collect())),
        }
    };

    // Inside the body of a method that reaches the instance of its own impl, that instance is
    // built from the function of the fixed point the body takes (assemble.rs functions).
    let knots = cx.knots.borrow();
    let knotted = |at: &str, imp: DefId, name: String| -> String {
        match knots.get(at) {
            Some((k, rec)) if *k == imp => format!("({name}.of {rec})"),
            _ => name,
        }
    };
    let calls = cx.inst_calls.borrow();
    let uses = cx.inst_uses.borrow();
    let groups = cx.head_groups.borrow();
    let mut errors: Vec<String> = Vec::new();
    // The instance that a letI binds for the impl imp, which rustc chose for tr, or None when
    // no Lean code asks for it.
    let chosen = |imp: DefId,
                  tr: rustc_middle::ty::TraitRef<'tcx>,
                  span: Span,
                  at: &str,
                  errors: &mut Vec<String>|
     -> crate::ir::Res<Option<String>> {
        match target(imp)? {
            Target::Named(name) => {
                crate::stats::inst(cx, "generated", tr);
                Ok(Some(knotted(at, imp, name)))
            }
            Target::Hand(stubs) => {
                // Nothing declares a class or type of the goal: no Lean code asks for it.
                let Some(goal) = late_goal(cx, revealed(cx, tr), span) else {
                    crate::stats::inst(cx, "undeclared", tr);
                    return Ok(None);
                };
                // A part of the goal is a type Lean infers from a body (a function item): no letI
                // can name it, and Lean's search decides it (Core/ExtractedGuard.lean refuses that).
                if has_hole(&goal) {
                    crate::stats::inst(cx, "hole", tr);
                    return Ok(None);
                }
                let class = goal.split_whitespace().next();
                let shown = |h: &crate::stubs::HandHead| {
                    h.name
                        .clone()
                        .unwrap_or_else(|| format!("instance : {}", show(&h.head)))
                };
                let meeting: Vec<String> = cx
                    .hand_heads
                    .iter()
                    .filter(|h| {
                        !h.low
                            && class_of(&h.head) == class
                            && !any_type_head(cx, &h.head, h.vars)
                            && meets_goal(cx, &goal, &h.head, h.vars)
                    })
                    .map(shown)
                    .collect();
                match (stubs.as_slice(), meeting.is_empty()) {
                    // The stub of an impl of a dependency that leaves a method uninterpreted:
                    // code without a model, refused at its use as stubgen.rs no_model refuses a
                    // function without one.
                    ([_, ..], true)
                        if cx.unmodelled_impls.borrow().contains(&imp)
                            && crate::stubgen::refuses_unmodelled() =>
                    {
                        let krate = cx.tcx.crate_name(imp.krate);
                        errors.push(format!("{}: rustc chose {}, an impl of the crate {krate}, for {tr}, and no hand instance models it: its instance would leave a method uninterpreted, so a proof could not unfold it and a run of the model would panic there", cx.loc(span), cx.tcx.def_path_str(imp)));
                        return Ok(None);
                    }
                    // The stub of the impl, this crate's first. Its binders are the impl's where
                    // clauses, which the use binds below it by name.
                    ([first, ..], true) => {
                        crate::stats::inst(cx, "stub", tr);
                        return Ok(Some(first.clone()));
                    }
                    // No Lean instance exists at the goal, so no Lean binder can ask for it: a
                    // hand model that took one would not elaborate (Core/ExtractedGuard.lean).
                    ([], true) => {
                        crate::stats::inst(cx, "none", tr);
                        return Ok(None);
                    }
                    _ => {}
                }
                let row = impl_row(cx, imp)
                    .map(|(t, a)| format!(": a row of NAMED for it would read {t} | {a}"))
                    .unwrap_or_default();
                let why = format!(
                    "the hand instances {} meet the goal, and no row of NAMED says that one of them models it{row}",
                    meeting.join(", ")
                );
                if let Some(e) = crate::stats::refusal(cx, tr, Some(imp), at, &why) {
                    errors.push(format!("{}: {e}", cx.loc(span)));
                }
                Ok(None)
            }
        }
    };
    let mut closes: Vec<usize> = vec![0; groups.len()];
    let mut out: [String; 5] = Default::default();
    for (text, slot) in texts.iter().zip(out.iter_mut()) {
        let mut rest = *text;
        while let Some(at) = rest.find('\u{1}') {
            slot.push_str(&rest[..at]);
            let after = &rest[at + 1..];
            let digits = after
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(after.len());
            let n: usize = after[..digits]
                .parse()
                .map_err(|_| "a malformed instance mark".to_string())?;
            let kind = after[digits..]
                .chars()
                .next()
                .ok_or("a malformed instance mark")?;
            rest = &after[digits + kind.len_utf8()..];
            match kind {
                DECL => {
                    let (_, inst, keyword) = &local[n];
                    slot.push_str(keyword);
                    if let Some(name) = &inst.name {
                        slot.push_str(&format!(" {name}"));
                    }
                }
                CALL => {
                    let c = &calls[n];
                    if let (Target::Named(name), true) = (target(c.imp)?, c.by_field) {
                        crate::stats::inst(cx, "byname", c.tr);
                        slot.push_str(&format!(" (self := {})", knotted(&c.at, c.imp, name)));
                    }
                }
                OPEN => {
                    let outer = std::mem::replace(&mut *cx.env.borrow_mut(), groups[n].env.clone());
                    let mut chain: Vec<(
                        usize,
                        String,
                        String,
                        Span,
                        rustc_middle::ty::TraitRef<'tcx>,
                    )> = Vec::new();
                    // The goals of the call that Lean's search fills: no letI of the call may
                    // meet one of them, or the search takes that letI there.
                    let mut searched: Vec<(String, Span, rustc_middle::ty::TraitRef<'tcx>)> =
                        Vec::new();
                    for b in &groups[n].binds {
                        let (inst, search) = match &b.inst {
                            Bound::Text(t) => (Some(t.clone()), false),
                            Bound::Use(i) => {
                                let u = &uses[*i];
                                let inst = chosen(u.imp, u.tr, u.span, &u.at, &mut errors)?;
                                let search = inst.is_none();
                                (inst, search)
                            }
                            Bound::Bound(i) => {
                                let u = &uses[*i];
                                let class = b
                                    .text
                                    .as_deref()
                                    .and_then(|t| t.split_whitespace().next())
                                    .unwrap_or("");
                                match target(u.imp)? {
                                    Target::Named(_)
                                        if knots.get(&u.at).is_some_and(|(k, _)| *k == u.imp) =>
                                    {
                                        errors.push(format!("{}: a method takes the instance of its own impl as the class of a bound that fixes associated types, which its fixed point does not build", cx.loc(u.span)));
                                        (None, false)
                                    }
                                    Target::Named(name) => {
                                        crate::stats::inst(cx, "generated", u.tr);
                                        (Some(format!("{name}.bound")), false)
                                    }
                                    // A bridge gives the class of the bound from the instance of
                                    // the impl, which the use binds by name (guard.rs BRIDGES).
                                    Target::Hand(_) if bridged(cx, class) => {
                                        crate::stats::inst(cx, "bridge", u.tr);
                                        (None, false)
                                    }
                                    Target::Hand(_) => {
                                        errors.push(format!("{}: rustc chose {} for {}, and a callee takes it as the class of a bound that fixes associated types: no instance generated for that impl gives that class", cx.loc(u.span), cx.tcx.def_path_str(u.imp), u.tr));
                                        (None, false)
                                    }
                                }
                            }
                            Bound::Call(i) => {
                                let c = &calls[*i];
                                match target(c.imp)? {
                                    Target::Named(_) if c.by_field => (None, false),
                                    _ => {
                                        let inst = chosen(c.imp, c.tr, c.span, &c.at, &mut errors)?;
                                        let search = inst.is_none();
                                        (inst, search)
                                    }
                                }
                            }
                        };
                        if inst.is_none() && !search {
                            continue;
                        }
                        let text = match &b.text {
                            Some(t) => t.clone(),
                            None => match late_goal(cx, revealed(cx, b.goal), b.span) {
                                Some(t) => t,
                                None => continue,
                            },
                        };
                        match inst {
                            Some(inst) => chain.push((b.depth, text, inst, b.span, b.goal)),
                            None => searched.push((text, b.span, b.goal)),
                        }
                    }
                    // Deeper instances outside: the instances above them take them.
                    chain.sort_by(|a, b| b.0.cmp(&a.0));
                    let mut kept: Vec<(String, String, rustc_middle::ty::TraitRef<'tcx>)> =
                        Vec::new();
                    // Each use of a forwarder needs the instance below it one level deeper. A use
                    // of that instance which no forwarder explains would get the forwarder too.
                    let depths = |t: &str, i: &str, step: usize| -> Vec<usize> {
                        let mut d: Vec<usize> = chain
                            .iter()
                            .filter(|c| c.1 == t && c.2 == i)
                            .map(|c| c.0 + step)
                            .collect();
                        d.sort_unstable();
                        d
                    };
                    let mut forwarded: Vec<(String, String, String, Span)> = Vec::new();
                    for (_, text, inst, span, goal) in chain.clone() {
                        if let Some(k) = kept
                            .iter()
                            .position(|(t, _, _)| *t == text || goals_meet(cx, t, &text))
                        {
                            let (_, i, g) = &kept[k];
                            if *i != inst {
                                // A hand instance whose only binder is its own goal forwards to
                                // the instance below it (impl BufMut for &mut T, a reference
                                // being its referent). Applied to that instance, it stands for
                                // both, and the letI binds the application.
                                match forwarder_over(cx, &inst, i) {
                                    Some(applied) => {
                                        forwarded.push((text.clone(), inst.clone(), i.clone(), span));
                                        kept[k].1 = applied;
                                    }
                                    // Another use of the forwarder, or of the instance below it,
                                    // which the depth check below matches with a forwarder.
                                    None if forwarder_over(cx, &inst, "").is_some_and(|p| i.starts_with(&p)) => {}
                                    None if forwarded.iter().any(|(t, _, b, _)| *t == text && *b == inst) => {}
                                    None => errors.push(format!("{}: the call asks for {g} and for {goal}, which are both the goal {text} in Lean: {i} and {inst} would each stand for the other", cx.loc(span))),
                                }
                            }
                            continue;
                        }
                        kept.push((text, inst, goal));
                    }
                    for (text, fwd, below, span) in &forwarded {
                        if depths(text, fwd, 1) != depths(text, below, 0) {
                            errors.push(format!("{}: the call asks for the goal {text} of Lean both through {fwd} and for itself, where {below} stands for it: one letI cannot bind both", cx.loc(*span)));
                        }
                    }
                    for (text, span, goal) in &searched {
                        // Lean's search gives the instance below an identity forwarder: it stands
                        // for both.
                        kept.retain(|(t, i, _)| {
                            !(IDENTITY_FORWARDERS.contains(&i.as_str())
                                && (t == text || goals_meet(cx, t, text)))
                        });
                        if let Some((_, i, g)) = kept
                            .iter()
                            .find(|(t, _, _)| t == text || goals_meet(cx, t, text))
                        {
                            errors.push(format!("{}: the call asks for {g} and for {goal}, which are both the goal {text} in Lean: it binds {i} for the first, and Lean's search would take it for the second", cx.loc(*span)));
                        }
                    }
                    for g in &groups[n].binder_goals {
                        let Some(bt) = late_goal(cx, *g, rustc_span::DUMMY_SP) else {
                            continue;
                        };
                        // An identity forwarder with no instance below it in the chain stands
                        // for the binder below it: the binder gives the goal, and no letI binds
                        // the forwarder.
                        kept.retain(|(t, i, _)| {
                            !(IDENTITY_FORWARDERS.contains(&i.as_str()) && goals_meet(cx, t, &bt))
                        });
                        if let Some((_, i, kg)) =
                            kept.iter().find(|(t, _, _)| goals_meet(cx, t, &bt))
                        {
                            errors.push(format!("{}: the call asks for {kg} and for {g}, which are both the goal {bt} in Lean: it binds {i} for the first, and a binder of the definition gives the second, which Lean would take for the first", cx.loc(groups[n].binds.first().map_or(rustc_span::DUMMY_SP, |b| b.span))));
                        }
                    }
                    closes[n] = kept.len();
                    for (t, i, _) in kept {
                        slot.push_str(&format!("(letI : {t} := {i}; "));
                    }
                    *cx.env.borrow_mut() = outer;
                }
                CLOSE => slot.push_str(&")".repeat(closes[n])),
                _ => return Err("a malformed instance mark".into()),
            }
        }
        slot.push_str(rest);
    }
    if !errors.is_empty() {
        errors.sort();
        errors.dedup();
        return Err(errors.join("\n"));
    }
    Ok(out)
}

/// Impls of std at a wrapper of a type parameter whose methods call the impl of the content, so
/// that the impl at the wrapper means the impl at the content. Lean writes the wrapper as its
/// content, so the goal is the goal of a where clause of the impl of the same trait, which
/// rustc resolves too: a use binds that clause in place of the impl, and is refused when the
/// two Lean goals differ (Emit::forwarded). Each row: the trait, the impl's trait arguments as
/// rustc writes them, and the std source of the forwarding.
pub const FORWARD: &[(&str, &str, &str)] = &[
    (
        "core::fmt::Display",
        "&T",
        "core/src/fmt/mod.rs fmt_refs!: fn fmt(&self, f) is Display::fmt(&**self, f)",
    ),
    (
        "core::fmt::Debug",
        "&T",
        "core/src/fmt/mod.rs fmt_refs!: fn fmt(&self, f) is Debug::fmt(&**self, f)",
    ),
    (
        "core::fmt::Debug",
        "&mut T",
        "core/src/fmt/mod.rs fmt_refs!: fn fmt(&self, f) is Debug::fmt(&**self, f)",
    ),
    (
        "core::fmt::Debug",
        "alloc::boxed::Box<T, A>",
        "alloc/src/boxed.rs: fn fmt(&self, f) is Debug::fmt(&**self, f)",
    ),
    (
        "core::hash::Hash",
        "&T",
        "core/src/hash/mod.rs: fn hash(&self, state) is (**self).hash(state)",
    ),
    (
        "core::cmp::PartialEq",
        "&A, &B",
        "core/src/cmp.rs: eq and ne are PartialEq's methods at (*self, *other)",
    ),
    (
        "core::cmp::PartialOrd",
        "&A, &B",
        "core/src/cmp.rs: each method is PartialOrd's method at (*self, *other)",
    ),
    (
        "core::convert::AsRef",
        "&T, U",
        "core/src/convert/mod.rs: fn as_ref(&self) is <T as AsRef<U>>::as_ref(*self)",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "&mut I",
        "core/src/iter/traits/iterator.rs: next, size_hint, advance_by and nth are those of **self",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "alloc::boxed::Box<I, A>",
        "alloc/src/boxed/iter.rs: next, size_hint and nth are those of **self, and last yields the items of **self",
    ),
    (
        "core::future::future::Future",
        "&mut F",
        "core/src/future/future.rs: poll is F::poll(Pin::new(&mut **self), cx), Output is F::Output",
    ),
    (
        "core::future::future::Future",
        "core::pin::Pin<P>",
        "core/src/future/future.rs: poll is <P::Target as Future>::poll(self.as_deref_mut(), cx), Output is that of P::Target. Used only where P is a reference or a Box, whose DerefMut gives the pointee (Emit::forwarded refuses any other P)",
    ),
    (
        "core::default::Default",
        "alloc::rcs::arc::Arc<T>",
        "alloc/src/rcs/arc.rs: default() is an Arc whose data is T::default()",
    ),
];

/// The hand models of impls of other crates, by name: a use binds the named instance at the
/// head of the call (Emit::bound_by_head), and a use of an impl that has a hand instance at
/// its goal but no row here is refused. Each row: the trait, the impl's trait arguments, the
/// Lean instances that model the impl at the goals of their heads (a use takes the one whose
/// head fixes its goal), and why. A row is the trust that the instance models the impl.
pub const NAMED: &[(&str, &str, &[&str], &str)] = &[
    (
        "core::convert::From",
        "alloc::string::String, &str",
        &["alloc.string.String.instFromStr"],
        "helper: the hand model of impl From<&str> for String. Both are Lean strings, so its goal is From String String, where the instance of impl<T> From<T> for T also applies",
    ),
    (
        "core::iter::traits::collect::IntoIterator",
        "core::option::Option<T>",
        &["instIntoIteratorOption"],
        "helper: the hand model of impl IntoIterator for Option<T>. Its goal IntoIterator (Option X) also meets the hand model of impl<I: Iterator> IntoIterator for I",
    ),
    (
        "core::convert::From",
        "T, T",
        &["core.convert.instFromSelf"],
        "helper: the hand model of impl<T> From<T> for T, whose from(t) is t. Its head From X X is also the head of impl<T> From<T> for Box<T>, Box<T> being T in Lean",
    ),
    (
        "core::iter::traits::collect::IntoIterator",
        "I",
        &[
            "core.iter.instIntoIteratorIter",
            "instIntoIteratorPinnedIter",
        ],
        "helper: the hand models of impl<I: Iterator> IntoIterator for I, whose into_iter(self) is self, at the class and at the class of the bound (IntoIterator.Pinned). Its head IntoIterator X is an instance of the head of every impl of IntoIterator",
    ),
    (
        "core::iter::traits::collect::IntoIterator",
        "alloc::vec::Vec<T, A>",
        &[
            "alloc.vec.instIntoIteratorVec",
            "instIntoIteratorPinnedArray",
        ],
        "helper: the hand models of impl IntoIterator for Vec<T, A>, at the class and at the class of the bound (IntoIterator.Pinned). Vec<T>, [T; N] and Box<[T]> are all Array T in Lean, and the model of impl<I: Iterator> IntoIterator for I meets every goal of the class",
    ),
    (
        "core::iter::traits::collect::IntoIterator",
        "[T; N]",
        &[
            "core.array.instIntoIteratorArray",
            "instIntoIteratorPinnedArray",
        ],
        "helper: the hand models of impl IntoIterator for [T; N], at the class (of low priority) and at the class of the bound (IntoIterator.Pinned). Vec<T> is Array T in Lean too, and the models of impl IntoIterator for Vec<T, A> and of impl<I: Iterator> IntoIterator for I meet the goal",
    ),
    (
        "core::iter::traits::collect::IntoIterator",
        "alloc::collections::btree::map::BTreeMap<K, V, A>",
        &["alloc.collections.btree.map.instIntoIteratorBTreeMap"],
        "helper: the hand model of impl IntoIterator for BTreeMap<K, V, A>. The model of impl<I: Iterator> IntoIterator for I meets every goal of the class",
    ),
    (
        "core::iter::traits::collect::IntoIterator",
        "alloc::collections::vec_deque::VecDeque<T, A>",
        &["instIntoIteratorVecDeque", "instIntoIteratorPinnedVecDeque"],
        "helper: the hand models of impl IntoIterator for VecDeque<T, A>, at the class and at the class of the bound (IntoIterator.Pinned). The model of impl<I: Iterator> IntoIterator for I meets every goal of the class",
    ),
    (
        "core::iter::traits::collect::Extend",
        "alloc::collections::vec_deque::VecDeque<T, A>, T",
        &["instExtendVecDeque"],
        "helper: the hand model of impl Extend<T> for VecDeque<T, A>. The impl Extend<&T> for VecDeque<T, A> has the same head in Lean",
    ),
    (
        "core::iter::traits::collect::Extend",
        "alloc::collections::btree::map::BTreeMap<K, V, A>, (K, V)",
        &["alloc.collections.btree.map.instExtendBTreeMap"],
        "helper: the hand model of impl Extend<(K, V)> for BTreeMap<K, V, A>. The impl Extend<(&K, &V)> for BTreeMap<K, V, A> has the same head in Lean",
    ),
    (
        "core::iter::traits::collect::FromIterator",
        "alloc::vec::Vec<T>, T",
        &["alloc.vec.instFromIteratorVec"],
        "helper: the hand model of impl FromIterator<T> for Vec<T>. The impl FromIterator<T> for Box<[T]> has the same head in Lean",
    ),
    (
        "core::iter::traits::collect::FromIterator",
        "futures_util::stream::futures_unordered::FuturesUnordered<Fut>, Fut",
        &["futures_util.stream.futures_unordered.instFromIteratorFuturesUnordered"],
        "helper: the hand model of impl FromIterator<Fut> for futures_util::stream::futures_unordered::FuturesUnordered<Fut>",
    ),
    (
        "core::default::Default",
        "alloc::vec::Vec<T>",
        &["alloc.vec.instDefaultVec"],
        "helper: the hand model of impl Default for Vec<T>, an empty vector. The impls of Default for [T; N] and Box<[T]> have the same head in Lean, and [T; N]'s gives N values: it has no model",
    ),
    (
        "core::default::Default",
        "alloc::rcs::arc::Weak<T>",
        &[
            "alloc.rcs.arc.instDefaultWeak",
            "Commonware.Std.instDefaultArcWeak",
        ],
        "helper: the hand models of impl Default for Weak<T>, Weak::new(), of the plain and of the counted Arc (Std/Arc.lean). The head of the plain one names the global allocator, which the impl's head leaves to a parameter",
    ),
    (
        "core::default::Default",
        "(U, T)",
        &["instDefaultProd"],
        "helper: the hand model of impl Default for (U, T) (Std/CoreInst.lean): the default of the first element, then of the second, the first dropped while a panic of the second unwinds",
    ),
    (
        "core::clone::Clone",
        "alloc::string::String",
        &["alloc.string.instCloneString"],
        "helper: the hand model of impl Clone for String. Box<str> is String in Lean too and has an impl Clone of its own",
    ),
    (
        "core::clone::Clone",
        "alloc::vec::Vec<T, A>",
        &["alloc.vec.instCloneVec"],
        "helper: the hand model of impl Clone for Vec<T, A> (Std/VecClone.lean): the elements cloned in order, and the clones made so far dropped in order when one panics",
    ),
    (
        "core::clone::Clone",
        "core::ops::range::RangeInclusive<Idx>",
        &["core.ops.range.instCloneRangeInclusive"],
        "helper: the hand model of the derived impl Clone for RangeInclusive<Idx> (Std/VecClone.lean): the start, then the end, then the flag",
    ),
    (
        "core::clone::Clone",
        "core::iter::sources::once::Once<T>",
        &["instCloneOnce"],
        "helper: the hand model of the derived impl Clone for Once<T> (Std/Adapters.lean): the clone of the element not yet yielded",
    ),
    (
        "core::clone::Clone",
        "core::iter::adapters::map::Map<I, F>",
        &["instCloneMap"],
        "helper: the hand model of the derived impl Clone for Map<I, F> (Std/Adapters.lean): the iterator, then the closure",
    ),
    (
        "core::clone::Clone",
        "core::iter::adapters::copied::Copied<I>",
        &["instCloneCopied"],
        "helper: the hand model of the derived impl Clone for Copied<I> (Std/Iter.lean): the inner iterator",
    ),
    (
        "core::clone::Clone",
        "core::ops::range::Range<Idx>",
        &["core.ops.range.instCloneRange"],
        "helper: the hand model of the derived impl Clone for Range<Idx> (Std/VecClone.lean): the start, then the end",
    ),
    (
        "core::convert::From",
        "alloc::rcs::arc::Arc<[T], A>, alloc::vec::Vec<T, A>",
        &[
            "Commonware.Std.instFromArcSliceVec",
            "core.convert.instFromSelf",
        ],
        "helper: the hand models of impl From<Vec<T, A>> for Arc<[T], A> (Std/VecClone.lean): a counted Arc is a new count cell around the elements, an erased Arc is the elements, which impl<T> From<T> for T gives",
    ),
    (
        "core::convert::From",
        "alloc::rcs::arc::Arc<[T]>, &[T]",
        &["Commonware.Std.instFromArcSliceClone"],
        "helper: the hand model of impl<T: Clone> From<&[T]> for Arc<[T]> at a counted Arc (Std/VecClone.lean): each element cloned in order, the clones made so far dropped in order when one panics, then a new count cell around the clones. An erased Arc over elements that are not Copy is refused (arcs.rs wrapper_from)",
    ),
    (
        "core::fmt::Display",
        "str",
        &["core.fmt.instDisplayStr"],
        "helper: the hand model of impl Display for str. str and String are both String in Lean, and the model of impl Display for String has the same head",
    ),
    (
        "core::fmt::Display",
        "alloc::string::String",
        &["core.fmt.instDisplayString"],
        "helper: the hand model of impl Display for String. str and String are both String in Lean, and the model of impl Display for str has the same head",
    ),
    (
        "core::convert::AsRef",
        "[T], [T]",
        &["core.slice.instAsRefSlice"],
        "helper: the hand model of impl AsRef<[T]> for [T], the elements. [T; N] and Vec<T> are Array T in Lean too, with impls of AsRef<[T]> of their own",
    ),
    (
        "core::ops::index::Index",
        "[T], I",
        &[
            "core.slice.instIndexRange",
            "core.slice.instIndexRangeFrom",
            "core.slice.instIndexRangeTo",
            "core.slice.instIndexRangeToInclusive",
            "core.slice.instIndexRangeFull",
        ],
        "helper: the hand models of impl<T, I: SliceIndex<[T]>> Index<I> for [T] at each range of usize: their heads name the range type, which the impl's head leaves to a parameter",
    ),
    (
        "core::ops::index::Index",
        "[T; N], I",
        &[
            "core.slice.instIndexRange",
            "core.slice.instIndexRangeFrom",
            "core.slice.instIndexRangeTo",
            "core.slice.instIndexRangeToInclusive",
            "core.slice.instIndexRangeFull",
        ],
        "helper: the models of impl Index<I> for [T] at each range of usize: impl Index<I> for [T; N] indexes the array as a slice (core/src/array/mod.rs: Index::index(self as &[T], index))",
    ),
    (
        "core::ops::index::IndexMut",
        "[T], I",
        &[
            "core.slice.instIndexMutRange",
            "core.slice.instIndexMutRangeFrom",
            "core.slice.instIndexMutRangeTo",
            "core.slice.instIndexMutRangeToInclusive",
            "core.slice.instIndexMutRangeFull",
        ],
        "helper: the hand models of impl<T, I: SliceIndex<[T]>> IndexMut<I> for [T] at each range of usize: their heads name the range type, which the impl's head leaves to a parameter",
    ),
    (
        "core::ops::index::IndexMut",
        "[T; N], I",
        &[
            "core.slice.instIndexMutRange",
            "core.slice.instIndexMutRangeFrom",
            "core.slice.instIndexMutRangeTo",
            "core.slice.instIndexMutRangeToInclusive",
            "core.slice.instIndexMutRangeFull",
        ],
        "helper: the models of impl IndexMut<I> for [T] at each range of usize: impl IndexMut<I> for [T; N] indexes the array as a slice (core/src/array/mod.rs: IndexMut::index_mut(self as &mut [T], index))",
    ),
    (
        "core::ops::index::Index",
        "alloc::vec::Vec<T, A>, I",
        &[
            "alloc.vec.instIndexUsize",
            "core.slice.instIndexRange",
            "core.slice.instIndexRangeFrom",
            "core.slice.instIndexRangeTo",
            "core.slice.instIndexRangeToInclusive",
            "core.slice.instIndexRangeFull",
        ],
        "helper: the hand model of impl Index<usize> for Vec<T, A>, and the models of impl Index<I> for [T] at each range of usize: impl Index<I> for Vec<T, A> indexes the vector as a slice (alloc/src/vec/mod.rs: Index::index(&**self, index))",
    ),
    (
        "core::ops::index::Index",
        "alloc::collections::vec_deque::VecDeque<T, A>, usize",
        &["instIndexVecDequeUsize"],
        "helper: the hand model of impl Index<usize> for alloc::collections::vec_deque::VecDeque<T, A>",
    ),
    (
        "core::ops::index::IndexMut",
        "alloc::collections::vec_deque::VecDeque<T, A>, usize",
        &["instIndexMutVecDequeUsize"],
        "helper: the hand model of impl IndexMut<usize> for alloc::collections::vec_deque::VecDeque<T, A>: get_mut(index).expect(\"Out of bounds access\"), the element and a write-back",
    ),
    (
        "core::ops::index::IndexMut",
        "alloc::vec::Vec<T, A>, I",
        &[
            "alloc.vec.instIndexMutUsize",
            "core.slice.instIndexMutRange",
            "core.slice.instIndexMutRangeFrom",
            "core.slice.instIndexMutRangeTo",
            "core.slice.instIndexMutRangeToInclusive",
            "core.slice.instIndexMutRangeFull",
        ],
        "helper: the hand model of impl IndexMut<usize> for Vec<T, A>, and the models of impl IndexMut<I> for [T] at each range of usize: impl IndexMut<I> for Vec<T, A> indexes the vector as a slice (alloc/src/vec/mod.rs: IndexMut::index_mut(&mut **self, index))",
    ),
    (
        "core::clone::Clone",
        "alloc::rcs::arc::Arc<T, A>",
        &["Commonware.Std.Arc.instClone"],
        "helper: the counted model of impl Clone for Arc<T, A>. A counted Rc<T, A> is the same Lean type, with an impl Clone of its own",
    ),
    (
        "core::ops::range::RangeBounds",
        "core::ops::range::Range<T>, T",
        &["core.ops.range.instRangeBoundsRange"],
        "helper: the hand model of impl RangeBounds<T> for Range<T>. The impl RangeBounds<T> for Range<&T> has the same head in Lean and returns the same bounds",
    ),
    (
        "core::ops::range::RangeBounds",
        "core::ops::range::RangeTo<T>, T",
        &["core.ops.range.instRangeBoundsRangeTo"],
        "helper: the hand model of impl RangeBounds<T> for RangeTo<T>. The impl RangeBounds<T> for RangeTo<&T> has the same head in Lean and returns the same bounds",
    ),
    (
        "core::ops::range::RangeBounds",
        "core::ops::range::RangeFrom<T>, T",
        &["core.ops.range.instRangeBoundsRangeFrom"],
        "helper: the hand model of impl RangeBounds<T> for RangeFrom<T>. The impl RangeBounds<T> for RangeFrom<&T> has the same head in Lean and returns the same bounds",
    ),
    (
        "core::ops::range::RangeBounds",
        "core::ops::range::RangeInclusive<T>, T",
        &["core.ops.range.instRangeBoundsRangeInclusive"],
        "helper: the hand model of impl RangeBounds<T> for RangeInclusive<T>. The impl RangeBounds<T> for RangeInclusive<&T> has the same head in Lean and returns the same bounds",
    ),
    // The hand models of the impls of std, core and the runtime that generated code uses.
    (
        "bytes::buf::buf_impl::Buf",
        "&[u8]",
        &["instBufArrayU8"],
        "helper: the hand model of impl Buf for &[u8]",
    ),
    (
        "bytes::buf::buf_impl::Buf",
        "&mut T",
        &["bytes.buf.buf_impl.instBufRefMut"],
        "helper: the hand model of impl Buf for &mut T: deref_forward_buf! forwards every method of the class to T",
    ),
    (
        "bytes::buf::buf_impl::Buf",
        "bytes::buf::take::Take<T>",
        &["bytes.buf.take.Take.instBuf"],
        "helper: the hand model of impl Buf for Take<T>: the inner buffer cut to the limit",
    ),
    (
        "bytes::buf::buf_mut::BufMut",
        "&mut [u8]",
        &["instBufMutMutSliceU8"],
        "helper: the hand model of impl BufMut for &mut [u8], a window into the slice that advances as it is written",
    ),
    (
        "bytes::buf::buf_mut::BufMut",
        "alloc::vec::Vec<u8>",
        &["alloc.vec.instBufMutVecU8"],
        "helper: the hand model of impl BufMut for Vec<u8> (Std/VecBufMut.lean): put_slice is extend_from_slice, put_bytes a resize, put the impl's own, each reserving first; chunk_mut and advance_mut have no region (value_region refuses them)",
    ),
    (
        "bytes::buf::buf_mut::BufMut",
        "&mut T",
        &["bytes.buf.buf_mut.instBufMutRefMut"],
        "helper: the hand model of impl BufMut for &mut T: remaining_mut, chunk_mut, advance_mut and put_slice are those of T, put_bytes and put the defaults of bytes over them, which deref_forward_bufmut! does not forward",
    ),
    (
        "bytes::buf::buf_mut::BufMut",
        "bytes::buf::limit::Limit<T>",
        &["bytes.buf.limit.Limit.instBufMut"],
        "helper: the hand model of impl BufMut for Limit<T>: the inner writer cut to the limit",
    ),
    (
        "bytes::buf::buf_mut::BufMut",
        "bytes::buf::chain::Chain<T, U>",
        &["bytes.buf.chain.Chain.instBufMut"],
        "helper: the hand model of impl BufMut for Chain<T, U>: a until it has no room, then b",
    ),
    (
        "core::clone::Clone",
        "bytes::bytes::Bytes",
        &["instCloneBytes"],
        "helper: the hand model of impl Clone for bytes::bytes::Bytes",
    ),
    (
        "core::clone::Clone",
        "core::num::nonzero::NonZero<T>",
        &["instCloneNonZero"],
        "helper: the hand model of impl Clone for core::num::nonzero::NonZero<T>",
    ),
    (
        "core::clone::Clone",
        "core::option::Option<T>",
        &["instCloneOption"],
        "helper: the hand model of impl Clone for core::option::Option<T>",
    ),
    (
        "core::clone::Clone",
        "core::result::Result<T, E>",
        &["instCloneResult"],
        "helper: the hand model of impl Clone for core::result::Result<T, E>",
    ),
    (
        "core::clone::Clone",
        "core::slice::iter::Iter<T>",
        &["instCloneSliceIter"],
        "helper: the hand model of impl Clone for core::slice::iter::Iter<T>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::iter::adapters::enumerate::Enumerate<I>",
        &["core.iter.adapters.enumerate.instIteratorEnumerate"],
        "helper: the hand model of impl<I: Iterator> Iterator for Enumerate<I> (Std/Adapters.lean)",
    ),
    (
        "core::clone::Clone",
        "futures_util::future::future::shared::Shared<Fut>",
        &["instCloneShared"],
        "helper: the hand model of impl Clone for futures_util::future::future::shared::Shared<Fut>",
    ),
    (
        "core::cmp::Ord",
        "u64",
        &["instOrdU64"],
        "helper: the hand model of impl Ord for u64",
    ),
    (
        "core::cmp::Ord",
        "u8",
        &["instOrdU8"],
        "helper: the hand model of impl Ord for u8",
    ),
    (
        "core::cmp::Ord",
        "usize",
        &["instOrdUsize_1"],
        "helper: the hand model of impl Ord for usize",
    ),
    (
        "core::cmp::PartialEq",
        "(U, T), (U, T)",
        &["instPartialEqProd"],
        "helper: the hand model of impl PartialEq for (U, T), (U, T)",
    ),
    (
        "core::cmp::PartialEq",
        "core::option::Option<T>, core::option::Option<T>",
        &["instPartialEqOption"],
        "helper: the hand model of impl PartialEq for core::option::Option<T>, core::option::Option<T>",
    ),
    (
        "core::cmp::PartialEq",
        "u16, u16",
        &["instPartialEqU16"],
        "helper: the hand model of impl PartialEq for u16, u16",
    ),
    (
        "core::cmp::PartialEq",
        "u32, u32",
        &["instPartialEqU32"],
        "helper: the hand model of impl PartialEq for u32, u32",
    ),
    (
        "core::cmp::PartialEq",
        "u64, u64",
        &["instPartialEqU64"],
        "helper: the hand model of impl PartialEq for u64, u64",
    ),
    (
        "core::cmp::PartialEq",
        "usize, usize",
        &["instPartialEqUsize"],
        "helper: the hand model of impl PartialEq for usize, usize",
    ),
    (
        "core::cmp::PartialOrd",
        "u32, u32",
        &["instPartialOrdU32"],
        "helper: the hand model of impl PartialOrd for u32, u32",
    ),
    (
        "core::cmp::PartialOrd",
        "u64, u64",
        &["instPartialOrdU64"],
        "helper: the hand model of impl PartialOrd for u64, u64",
    ),
    (
        "core::cmp::PartialOrd",
        "usize, usize",
        &["instPartialOrdUsize"],
        "helper: the hand model of impl PartialOrd for usize, usize",
    ),
    (
        "core::convert::AsRef",
        "bytes::bytes::Bytes, [u8]",
        &["instAsRefBytesArrayU8"],
        "helper: the hand model of impl AsRef for bytes::bytes::Bytes, [u8]",
    ),
    (
        "core::convert::From",
        "u32, u8",
        &["instFromU32U8"],
        "helper: the hand model of impl From for u32, u8",
    ),
    (
        "core::convert::From",
        "u64, bool",
        &["instFromU64Bool"],
        "helper: the hand model of impl From for u64, bool",
    ),
    (
        "core::convert::From",
        "u64, u16",
        &["instFromU64U16"],
        "helper: the hand model of impl From for u64, u16",
    ),
    (
        "core::convert::From",
        "u64, u32",
        &["instFromU64U32"],
        "helper: the hand model of impl From for u64, u32",
    ),
    (
        "core::convert::From",
        "usize, u16",
        &["instFromUsizeU16"],
        "helper: the hand model of impl From for usize, u16",
    ),
    (
        "core::convert::Into",
        "T, U",
        &["instIntoOfFrom"],
        "helper: the hand model of impl Into for T, U",
    ),
    (
        "core::convert::TryFrom",
        "u32, usize",
        &["instTryFromU32Usize"],
        "helper: the hand model of impl TryFrom for u32, usize",
    ),
    (
        "core::convert::TryFrom",
        "u16, usize",
        &["instTryFromU16Usize"],
        "helper: the hand model of impl TryFrom<usize> for u16 (Std/CoreOps.lean): the value when it fits in 16 bits, else the error",
    ),
    (
        "core::convert::TryFrom",
        "usize, u32",
        &["instTryFromUsizeU32"],
        "helper: the hand model of impl TryFrom for usize, u32",
    ),
    (
        "core::convert::TryFrom",
        "usize, u64",
        &["instTryFromUsizeU64"],
        "helper: the hand model of impl TryFrom for usize, u64",
    ),
    (
        "core::convert::TryInto",
        "T, U",
        &["instTryIntoOfTryFrom"],
        "helper: the hand model of impl TryInto for T, U",
    ),
    (
        "core::default::Default",
        "ahash::hash_map::AHashMap<K, V, ahash::random_state::RandomState>",
        &["instDefaultAHashMapRandomState"],
        "helper: the hand model of impl Default for ahash::hash_map::AHashMap<K, V, ahash::random_state::RandomState>",
    ),
    (
        "core::default::Default",
        "ahash::random_state::RandomState",
        &["instDefaultAhashRandomState"],
        "helper: the hand model of impl Default for ahash::random_state::RandomState (Std/Sets.lean): RandomState::new(), whose random keys the model does not hold, since it does not hash",
    ),
    (
        "core::default::Default",
        "lock_api::mutex::Mutex<R, T>",
        &["instDefaultMutexOfCell"],
        "helper: the hand model of impl Default for lock_api::mutex::Mutex<R, T>",
    ),
    (
        "core::default::Default",
        "u8",
        &["instDefaultU8"],
        "helper: the hand model of impl Default for u8",
    ),
    (
        "core::default::Default",
        "u16",
        &["instDefaultU16"],
        "helper: the hand model of impl Default for u16",
    ),
    (
        "core::default::Default",
        "u32",
        &["instDefaultU32"],
        "helper: the hand model of impl Default for u32",
    ),
    (
        "core::default::Default",
        "u64",
        &["instDefaultU64"],
        "helper: the hand model of impl Default for u64",
    ),
    (
        "core::default::Default",
        "usize",
        &["instDefaultUsize"],
        "helper: the hand model of impl Default for usize",
    ),
    (
        "core::fmt::Debug",
        "()",
        &["core.fmt.instDebugUnit"],
        "helper: the hand model of impl Debug for ()",
    ),
    (
        "core::fmt::Debug",
        "[T]",
        &["core.fmt.instDebugArray"],
        "helper: the hand model of impl Debug for [T], a debug list of the elements. [T; N] and Vec<T> are Array T in Lean too, and their impls format the elements as a slice",
    ),
    (
        "core::fmt::Debug",
        "[T; N]",
        &["core.fmt.instDebugArray"],
        "helper: the model of impl Debug for [T]: impl Debug for [T; N] is Debug::fmt(&&self[..], f) (core/src/array/mod.rs)",
    ),
    (
        "core::fmt::Debug",
        "alloc::vec::Vec<T, A>",
        &["core.fmt.instDebugArray"],
        "helper: the model of impl Debug for [T]: impl Debug for Vec<T, A> is Debug::fmt(&**self, f) (alloc/src/vec/mod.rs)",
    ),
    (
        "core::fmt::Debug",
        "alloc::string::String",
        &["core.fmt.instDebugString"],
        "helper: the hand model of impl Debug for String. str and String are both String in Lean, and the model of impl Debug for str has the same head",
    ),
    (
        "core::fmt::Debug",
        "bool",
        &["core.fmt.instDebugBool"],
        "helper: the hand model of impl Debug for bool",
    ),
    (
        "core::fmt::Debug",
        "core::alloc::layout::LayoutError",
        &["core.fmt.instDebugLayoutError"],
        "helper: the hand model of the derived impl Debug for LayoutError, a unit struct: write_str of its name",
    ),
    (
        "core::fmt::Debug",
        "core::array::TryFromSliceError",
        &["core.fmt.instDebugTryFromSliceError"],
        "helper: the hand model of the derived impl Debug for TryFromSliceError(()), a tuple struct (core/src/array/mod.rs 179-182): debug_struct_field1_finish of its name and the Debug of (), which is write_str \"()\"",
    ),
    (
        "core::fmt::Debug",
        "core::num::error::TryFromIntError",
        &["core.fmt.instDebugTryFromIntError"],
        "helper: the hand model of the derived impl Debug for TryFromIntError(pub(crate) IntErrorKind), a tuple struct (core/src/num/error.rs 6-9): debug_struct_field1_finish of its name and its kind, whose derived Debug writes the variant's name (core/src/num/error.rs 85-123)",
    ),
    (
        "core::fmt::Debug",
        "core::option::Option<T>",
        &["core.fmt.instDebugOption"],
        "helper: the hand model of the derived impl Debug for Option<T>",
    ),
    (
        "core::fmt::Debug",
        "hashbrown::table::AbsentEntry<T, A>",
        &["core.fmt.instDebugAbsentEntry"],
        "helper: the hand model of impl<T: Debug, A: Allocator> Debug for AbsentEntry<'_, T, A> of hashbrown 0.17.1: write_str of its name, which reads nothing of the table",
    ),
    (
        "core::fmt::Debug",
        "str",
        &["core.fmt.instDebugStr"],
        "helper: the hand model of impl Debug for str. str and String are both String in Lean, and the model of impl Debug for String has the same head",
    ),
    (
        "core::fmt::Debug",
        "u16",
        &["core.fmt.instDebugU16"],
        "helper: the hand model of impl Debug for u16",
    ),
    (
        "core::fmt::Debug",
        "u32",
        &["core.fmt.instDebugU32"],
        "helper: the hand model of impl Debug for u32",
    ),
    (
        "core::fmt::Debug",
        "u64",
        &["core.fmt.instDebugU64"],
        "helper: the hand model of impl Debug for u64",
    ),
    (
        "core::fmt::Debug",
        "u8",
        &["core.fmt.instDebugU8"],
        "helper: the hand model of impl Debug for u8",
    ),
    (
        "core::fmt::Debug",
        "usize",
        &["core.fmt.instDebugUsize"],
        "helper: the hand model of impl Debug for usize",
    ),
    (
        "core::fmt::Display",
        "u64",
        &["core.fmt.instDisplayU64"],
        "helper: the hand model of impl Display for u64",
    ),
    (
        "core::fmt::Display",
        "bytes::TryGetError",
        &["bytes.instDisplayTryGetError"],
        "helper: the hand model of impl Display for bytes::TryGetError (Std/Panicking.lean), the message with the requested and the available counts",
    ),
    (
        "core::fmt::Display",
        "u8",
        &["core.fmt.instDisplayU8"],
        "helper: the hand model of impl Display for u8",
    ),
    (
        "core::fmt::Display",
        "usize",
        &["core.fmt.instDisplayUsize"],
        "helper: the hand model of impl Display for usize",
    ),
    (
        "core::iter::range::Step",
        "u64",
        &["instStepU64"],
        "helper: the hand model of impl Step for u64",
    ),
    (
        "core::iter::range::Step",
        "usize",
        &["instStepUsize"],
        "helper: the hand model of impl Step for usize",
    ),
    (
        "core::iter::range::Step",
        "u32",
        &["instStepU32"],
        "helper: the hand model of impl Step for u32 (Std/Adapters.lean, range.rs 308-360)",
    ),
    (
        "core::iter::range::Step",
        "u16",
        &["instStepU16"],
        "helper: the hand model of impl Step for u16 (Std/Adapters.lean, range.rs 308-360)",
    ),
    (
        "core::iter::range::Step",
        "u8",
        &["instStepU8"],
        "helper: the hand model of impl Step for u8 (Std/Adapters.lean, range.rs 308-360)",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::iter::adapters::flatten::FlatMap<I, U, F>",
        &["core.iter.adapters.flatten.instIteratorFlatMap"],
        "helper: the hand model of impl Iterator for FlatMap<I, U, F> (Std/Flatten.lean): FlattenCompat over a fuse of Map<I, F>, for an inner type U that exact.rs flat_map_inner accepts",
    ),
    (
        "core::iter::traits::double_ended::DoubleEndedIterator",
        "alloc::collections::btree::map::Keys<K, V>",
        &["instDoubleEndedIteratorKeys"],
        "helper: the hand model of impl DoubleEndedIterator for alloc::collections::btree::map::Keys<K, V>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::iter::adapters::step_by::StepBy<I>",
        &["instIteratorStepBy"],
        "helper: the hand model of impl Iterator for StepBy<I> (Std/IterMore.lean): nth(0) the first time, nth(step - 1) after it",
    ),
    (
        "core::clone::Clone",
        "core::iter::adapters::step_by::StepBy<I>",
        &["instCloneStepBy"],
        "helper: the hand model of the derived impl Clone for StepBy<I> (Std/IterMore.lean): the inner iterator, the step and the flag",
    ),
    (
        "core::iter::traits::exact_size::ExactSizeIterator",
        "core::slice::iter::Iter<T>",
        &["instExactSizeIteratorSliceIter"],
        "helper: the hand model of impl ExactSizeIterator for slice::Iter<T> (Std/ExactSize.lean): len!(self), the number of items left",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "alloc::collections::btree::map::ExtractIf<K, V, R, F, A>",
        &["instIteratorExtractIfOfOrdOfRangeBounds"],
        "helper: the hand model of impl Iterator for alloc::collections::btree::map::ExtractIf<K, V, R, F, A>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "alloc::collections::btree::map::IntoIter<K, V, A>",
        &["instIteratorIntoIter"],
        "helper: the hand model of impl Iterator for alloc::collections::btree::map::IntoIter<K, V, A>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "alloc::collections::btree::map::Iter<K, V>",
        &["instIteratorBTreeMapIter"],
        "helper: the hand model of impl Iterator for alloc::collections::btree::map::Iter<K, V>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "alloc::collections::btree::map::Keys<K, V>",
        &["instIteratorKeys"],
        "helper: the hand model of impl Iterator for alloc::collections::btree::map::Keys<K, V>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "alloc::collections::btree::set::Iter<T>",
        &["instIteratorIter"],
        "helper: the hand model of impl Iterator for alloc::collections::btree::set::Iter<T>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "alloc::collections::vec_deque::into_iter::IntoIter<T, A>",
        &["instIteratorVecDequeIntoIter"],
        "helper: the hand model of impl Iterator for alloc::collections::vec_deque::into_iter::IntoIter<T, A>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "alloc::collections::vec_deque::iter::Iter<T>",
        &["instIteratorVecDequeIter"],
        "helper: the hand model of impl Iterator for alloc::collections::vec_deque::iter::Iter<T>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "alloc::collections::vec_deque::iter_mut::IterMut<T>",
        &["instIteratorIterMut_1"],
        "helper: the hand model of impl Iterator for alloc::collections::vec_deque::iter_mut::IterMut<T>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "alloc::vec::into_iter::IntoIter<T, A>",
        &["instIteratorIntoIter_1"],
        "helper: the hand model of impl Iterator for alloc::vec::into_iter::IntoIter<T, A>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "alloc::vec::drain::Drain<T, A>",
        &["instIteratorVecDrain"],
        "helper: the hand model of impl Iterator for vec::Drain<T, A> (Std/VecDrain.lean): the first removed element not yet yielded",
    ),
    (
        "core::iter::traits::double_ended::DoubleEndedIterator",
        "alloc::vec::drain::Drain<T, A>",
        &["instDoubleEndedIteratorVecDrain"],
        "helper: the hand model of impl DoubleEndedIterator for vec::Drain<T, A> (Std/VecDrain.lean): the last removed element not yet yielded",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::array::iter::IntoIter<T>",
        &["instIteratorIntoIter_2"],
        "helper: the hand model of impl Iterator for core::array::iter::IntoIter<T>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::iter::adapters::chain::Chain<A, B>",
        &["instIteratorChainOfTypeEqItemOfDestruct"],
        "helper: the hand model of impl Iterator for core::iter::adapters::chain::Chain<A, B>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::iter::adapters::copied::Copied<I>",
        &["instIteratorCopied"],
        "helper: the hand model of impl Iterator for core::iter::adapters::copied::Copied<I>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::iter::adapters::enumerate::Enumerate<I>",
        &["core.iter.adapters.enumerate.instIteratorEnumerate"],
        "helper: the hand model of impl Iterator for core::iter::adapters::enumerate::Enumerate<I>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::iter::adapters::filter::Filter<I, P>",
        &["instIteratorFilter"],
        "helper: the hand model of impl Iterator for core::iter::adapters::filter::Filter<I, P>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::iter::adapters::map::Map<I, F>",
        &["instIteratorMapForallMOfTypeEqItem"],
        "helper: the hand model of impl Iterator for core::iter::adapters::map::Map<I, F>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::iter::adapters::rev::Rev<I>",
        &["instIteratorRevOfDoubleEndedIterator"],
        "helper: the hand model of impl Iterator for core::iter::adapters::rev::Rev<I>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::iter::adapters::take::Take<I>",
        &["instIteratorTake"],
        "helper: the hand model of impl Iterator for core::iter::adapters::take::Take<I>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::iter::sources::once::Once<T>",
        &["instIteratorOnce"],
        "helper: the hand model of impl Iterator for core::iter::sources::once::Once<T>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::ops::range::Range<A>",
        &["instIteratorRangeOfOrdOfStep"],
        "helper: the hand model of impl Iterator for core::ops::range::Range<A>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::ops::range::RangeInclusive<A>",
        &["instIteratorRangeInclusiveOfOrdOfStep"],
        "helper: the hand model of impl Iterator for core::ops::range::RangeInclusive<A>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::option::IntoIter<A>",
        &["instIteratorOptionIntoIter"],
        "helper: the hand model of impl Iterator for core::option::IntoIter<A>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::option::Iter<A>",
        &["instIteratorOptionIter"],
        "helper: the hand model of impl Iterator for core::option::Iter<A>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::slice::iter::Chunks<T>",
        &["instIteratorChunks"],
        "helper: the hand model of impl Iterator for core::slice::iter::Chunks<T>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::slice::iter::ChunksExact<T>",
        &["instIteratorChunksExact"],
        "helper: the hand model of impl Iterator for core::slice::iter::ChunksExact<T>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::slice::iter::Iter<T>",
        &["instIteratorSliceIter"],
        "helper: the hand model of impl Iterator for core::slice::iter::Iter<T>",
    ),
    (
        "core::iter::traits::iterator::Iterator",
        "core::slice::iter::IterMut<T>",
        &["instIteratorIterMut"],
        "helper: the hand model of impl Iterator for core::slice::iter::IterMut<T>",
    ),
    (
        "core::ops::bit::BitOrAssign",
        "u32, u32",
        &["instBitOrAssignU32"],
        "helper: the hand model of impl BitOrAssign for u32, u32",
    ),
    (
        "core::ops::bit::Shl",
        "u32, usize",
        &["instShlU32Usize", "instOutput_SelfU32Usize"],
        "helper: the hand model of impl Shl for u32, usize, as the class Shl and as the class of the bound Shl<usize, Output = u32>",
    ),
    (
        "core::ops::bit::ShrAssign",
        "u32, usize",
        &["instShrAssignU32Usize"],
        "helper: the hand model of impl ShrAssign for u32, usize",
    ),
    (
        "core::ops::deref::Deref",
        "ahash::hash_map::AHashMap<K, V, S>",
        &["instDerefAHashMap"],
        "helper: the hand model of impl Deref for ahash::hash_map::AHashMap<K, V, S> (Std/Sets.lean): the std HashMap it wraps",
    ),
    (
        "core::ops::deref::Deref",
        "alloc::string::String",
        &["instDerefString"],
        "helper: the hand model of impl Deref for alloc::string::String",
    ),
    (
        "core::ops::deref::Deref",
        "core::cell::Ref<T>",
        &["instDerefRef"],
        "helper: the hand model of impl Deref for core::cell::Ref<T>",
    ),
    (
        "core::ops::deref::Deref",
        "core::cell::RefMut<T>",
        &["instDerefRefMut"],
        "helper: the hand model of impl Deref for core::cell::RefMut<T>",
    ),
    (
        "core::ops::deref::Deref",
        "alloc::vec::Vec<T, A>",
        &["instDerefVec"],
        "helper: the hand model of impl Deref for alloc::vec::Vec<T, A>",
    ),
    (
        "core::ops::deref::Deref",
        "lock_api::mutex::MutexGuard<R, T>",
        &["instDerefMutexGuard"],
        "helper: the hand model of impl Deref for lock_api::mutex::MutexGuard<R, T>",
    ),
    (
        "core::ops::deref::Deref",
        "lock_api::rwlock::RwLockReadGuard<R, T>",
        &["instDerefRwLockReadGuard"],
        "helper: the hand model of impl Deref for lock_api::rwlock::RwLockReadGuard<R, T>",
    ),
    (
        "core::ops::deref::Deref",
        "lock_api::rwlock::RwLockWriteGuard<R, T>",
        &["instDerefRwLockWriteGuard"],
        "helper: the hand model of impl Deref for lock_api::rwlock::RwLockWriteGuard<R, T>",
    ),
    (
        "core::ops::deref::DerefMut",
        "ahash::hash_map::AHashMap<K, V, S>",
        &["instDerefMutAHashMap"],
        "helper: the hand model of impl DerefMut for ahash::hash_map::AHashMap<K, V, S> (Std/Sets.lean): the std HashMap it wraps, and the wrapper of a new one",
    ),
    (
        "core::ops::deref::DerefMut",
        "alloc::vec::Vec<T, A>",
        &["instDerefMutVec"],
        "helper: the hand model of impl DerefMut for alloc::vec::Vec<T, A>",
    ),
    (
        "core::ops::deref::DerefMut",
        "core::cell::RefMut<T>",
        &["instDerefMutRefMut"],
        "helper: the hand model of impl DerefMut for core::cell::RefMut<T>",
    ),
    (
        "core::ops::deref::DerefMut",
        "lock_api::mutex::MutexGuard<R, T>",
        &["instDerefMutMutexGuard"],
        "helper: the hand model of impl DerefMut for lock_api::mutex::MutexGuard<R, T>",
    ),
    (
        "core::ops::deref::DerefMut",
        "lock_api::rwlock::RwLockWriteGuard<R, T>",
        &["instDerefMutRwLockWriteGuard"],
        "helper: the hand model of impl DerefMut for lock_api::rwlock::RwLockWriteGuard<R, T>",
    ),
    (
        "core::ops::range::RangeBounds",
        "core::ops::range::RangeFull, T",
        &["instRangeBoundsRangeFull"],
        "helper: the hand model of impl RangeBounds for core::ops::range::RangeFull, T",
    ),
    (
        "core::ops::try_trait::FromResidual",
        "core::option::Option<T>, core::option::Option<!>",
        &["instFromResidualOptionEmpty"],
        "helper: the hand model of impl FromResidual for core::option::Option<T>, core::option::Option<!>",
    ),
    (
        "core::ops::try_trait::FromResidual",
        "core::result::Result<T, F>, core::result::Result<!, E>",
        &["instFromResidualResultEmptyOfFrom"],
        "helper: the hand model of impl FromResidual for core::result::Result<T, F>, core::result::Result<!, E>",
    ),
    (
        "core::ops::try_trait::Try",
        "core::option::Option<T>",
        &["instTryOption"],
        "helper: the hand model of impl Try for core::option::Option<T>",
    ),
    (
        "core::ops::try_trait::Try",
        "core::result::Result<T, E>",
        &["instTryResult"],
        "helper: the hand model of impl Try for core::result::Result<T, E>",
    ),
    (
        "core::slice::index::SliceIndex",
        "core::ops::range::Range<usize>, [T]",
        &["instSliceIndexRange"],
        "helper: the hand model of impl SliceIndex for core::ops::range::Range<usize>, [T]",
    ),
    (
        "core::slice::index::SliceIndex",
        "core::ops::range::RangeFrom<usize>, [T]",
        &["instSliceIndexRangeFrom"],
        "helper: the hand model of impl SliceIndex for core::ops::range::RangeFrom<usize>, [T]",
    ),
    (
        "core::slice::index::SliceIndex",
        "core::ops::range::RangeFull, [T]",
        &["instSliceIndexRangeFull"],
        "helper: the hand model of impl SliceIndex for core::ops::range::RangeFull, [T]",
    ),
    (
        "core::slice::index::SliceIndex",
        "core::ops::range::RangeTo<usize>, [T]",
        &["instSliceIndexRangeTo"],
        "helper: the hand model of impl SliceIndex for core::ops::range::RangeTo<usize>, [T]",
    ),
    (
        "core::slice::index::SliceIndex",
        "core::ops::range::RangeToInclusive<usize>, [T]",
        &["instSliceIndexRangeToInclusive"],
        "helper: the hand model of impl SliceIndex for core::ops::range::RangeToInclusive<usize>, [T]",
    ),
    (
        "core::slice::index::SliceIndex",
        "usize, [T]",
        &["instSliceIndexUsize"],
        "helper: the hand model of impl SliceIndex for usize, [T]",
    ),
    (
        "futures_core::stream::Stream",
        "futures_util::stream::futures_unordered::FuturesUnordered<Fut>",
        &["futures_util.stream.futures_unordered.instStreamFuturesUnordered"],
        "helper: the hand model of impl Stream for futures_util::stream::futures_unordered::FuturesUnordered<Fut>",
    ),
    (
        "thiserror::display::AsDisplay",
        "&T",
        &["thiserror.display.instAsDisplayRef"],
        "helper: the hand model of impl AsDisplay for &T",
    ),
];

/// The trait and the trait arguments of an impl of std as the table FORWARD writes them.
fn std_impl(cx: &Cx<'_, '_>, imp: DefId) -> Option<(String, String)> {
    if !crate::drops::is_std_item(cx.tcx, imp) {
        return None;
    }
    impl_row(cx, imp)
}

/// The trait and the trait arguments of an impl as the tables FORWARD and NAMED write them.
pub fn impl_row(cx: &Cx<'_, '_>, imp: DefId) -> Option<(String, String)> {
    let tcx = cx.tcx;
    let tr = tcx
        .impl_opt_trait_ref(imp)?
        .instantiate_identity()
        .skip_normalization();
    let trait_path = crate::names::rust_path(&crate::names::path(tcx, tr.def_id).ok()?);
    let args: Vec<String> = tr
        .args
        .iter()
        .filter_map(|a| a.as_type())
        .map(|t| pattern(cx, t))
        .collect();
    Some((trait_path, args.join(", ")))
}

/// A type as the tables FORWARD and NAMED write it: its definition path, its parameters by name.
fn pattern<'tcx>(cx: &Cx<'_, 'tcx>, t: rustc_middle::ty::Ty<'tcx>) -> String {
    use rustc_middle::ty;
    match t.kind() {
        ty::Param(p) => p.name.to_string(),
        ty::Ref(_, inner, ty::Mutability::Not) => format!("&{}", pattern(cx, *inner)),
        ty::Ref(_, inner, ty::Mutability::Mut) => format!("&mut {}", pattern(cx, *inner)),
        ty::Str => "str".into(),
        ty::Slice(e) => format!("[{}]", pattern(cx, *e)),
        ty::Adt(adt, args) => {
            let path = crate::names::path(cx.tcx, adt.did())
                .map(|p| crate::names::rust_path(&p))
                .unwrap_or_else(|_| t.to_string());
            // A defaulted allocator parameter is left out, as Rust prints it.
            let shown: Vec<String> = args.types().filter(|a| !matches!(a.kind(), ty::Adt(d, _) if crate::names::path(cx.tcx, d.did()).is_ok_and(|p| crate::names::rust_path(&p) == "alloc::alloc::Global"))).map(|a| pattern(cx, a)).collect();
            if shown.is_empty() {
                path
            } else {
                format!("{path}<{}>", shown.join(", "))
            }
        }
        _ => t.to_string(),
    }
}

/// The row of FORWARD that imp is, if any.
pub fn forwarding(
    cx: &Cx<'_, '_>,
    imp: DefId,
) -> Option<&'static (&'static str, &'static str, &'static str)> {
    let (t, args) = std_impl(cx, imp)?;
    FORWARD.iter().find(|(rt, ra, _)| *rt == t && *ra == args)
}

/// The key of the count of the uses that a row of NAMED binds to one of its instances.
pub fn named_key(t: &str, args: &str, name: &str) -> String {
    format!("named {t} | {args} | {name}")
}

/// The named hand model of imp from NAMED, with what the use records about it: the instance of
/// the row of imp whose head meets the Lean goal and has every variable fixed by it, which goal
/// translates. None when no row is imp's, the goal has a part Lean infers, or no instance of the
/// row that the hand models of the crate declare meets the goal: Lean's search cannot take one
/// either, and the strict rule decides. An error when several meet the goal.
pub fn named_model(
    cx: &Cx<'_, '_>,
    imp: DefId,
    goal: impl FnOnce() -> crate::ir::Res<String>,
) -> Option<Result<(&'static str, &'static str, String), String>> {
    let (t, args) = impl_row(cx, imp)?;
    let (_, _, names, why) = NAMED
        .iter()
        .find(|(rt, ra, _, _)| *rt == t && *ra == args)?;
    let goal = match goal() {
        Ok(g) => g,
        Err(e) => return Some(Err(e)),
    };
    // A letI cannot name a goal with a part that Lean infers from the body: the use is left to
    // the strict rule.
    if has_hole(&goal) {
        return None;
    }
    let goal = goal.as_str();
    // The instances of the row that the hand models of this crate declare. Where they declare
    // none, Lean cannot take one either: the strict rule decides the use.
    let declared: Vec<&crate::stubs::HandHead> = cx
        .hand_heads
        .iter()
        .filter(|h| h.name.as_deref().is_some_and(|n| names.contains(&n)))
        .collect();
    if declared.is_empty() {
        return None;
    }
    let mut meeting: Vec<&'static str> = Vec::new();
    for name in names.iter() {
        if declared
            .iter()
            .any(|h| h.name.as_deref() == Some(*name) && fixes_goal(cx, goal, &h.head, h.vars))
        {
            meeting.push(*name);
        }
    }
    match meeting.as_slice() {
        [one] => Some(Ok((*one, *why, named_key(&t, &args, one)))),
        // Lean's search cannot take an instance of the row either: the strict rule decides.
        [] => None,
        _ => Some(Err(format!(
            "rustc chose {}, and the instances {} of its row of the table NAMED all meet the goal {goal}",
            cx.tcx.def_path_str(imp),
            meeting.join(", ")
        ))),
    }
}

/// The one instance that the row of NAMED of imp lists at the class (a .Pinned class of the
/// bound), with the row's reason and its count key. Lean checks the rest of the goal where the
/// use binds it. None when the row lists none.
pub fn named_at_class(
    cx: &Cx<'_, '_>,
    imp: DefId,
    class: &str,
) -> Option<Result<(&'static str, &'static str, String), String>> {
    let (t, args) = impl_row(cx, imp)?;
    let (_, _, names, why) = NAMED
        .iter()
        .find(|(rt, ra, _, _)| *rt == t && *ra == args)?;
    let at: Vec<&'static str> = names
        .iter()
        .copied()
        .filter(|n| {
            cx.hand_heads
                .iter()
                .any(|h| h.name.as_deref() == Some(*n) && class_of(&h.head) == Some(class))
        })
        .collect();
    match at.as_slice() {
        [] => None,
        [one] => Some(Ok((*one, *why, named_key(&t, &args, one)))),
        _ => Some(Err(format!(
            "rustc chose {}, and the instances {} of its row of the table NAMED are all of the class {class}",
            cx.tcx.def_path_str(imp),
            at.join(", ")
        ))),
    }
}

/// True when a bridge of guard.rs that the hand models of the crate declare gives the class at
/// any type: Lean's search takes it there, from the instances it takes as binders.
pub fn bridged(cx: &Cx<'_, '_>, class: &str) -> bool {
    cx.hand_heads.iter().any(|h| {
        h.name
            .as_deref()
            .is_some_and(|n| crate::guard::BRIDGES.iter().any(|(b, _)| *b == n))
            && class_of(&h.head) == Some(class)
            && any_type_head(cx, &h.head, h.vars)
    })
}

/// True when the goal fixes every variable of an instance with this head, over vars variables:
/// a letI can bind it there, since nothing is left for Lean to infer. Lean unifies two
/// applications of one constant argument by argument before it unfolds them, so the terms as
/// written are tried first, then with abbreviations unfolded.
fn fixes_goal(cx: &Cx<'_, '_>, goal: &str, head: &Term, vars: usize) -> bool {
    let classes = cx.class_names.borrow().clone();
    let none = Abbrevs::new();
    let mut v = Vars::new(&[]);
    let t = parse(goal, &mut v);
    let mut names = Vec::new();
    constants(&t, &mut names);
    let fixes = |abbrevs: &Abbrevs| {
        let w = World {
            abbrevs,
            classes: &classes,
            rigid: &names,
        };
        let mut fresh = v.fresh;
        let g = w.renamed(&t, 0, &mut fresh);
        let base = fresh;
        let mut after = fresh + vars;
        let h = w.renamed(head, base, &mut after);
        let mut s = Subst::default();
        s.unify(&g, &h)
            && (base..base + vars).all(|i| !matches!(s.walk(&Term::Var(i)), Term::Var(_)))
    };
    fixes(&none) || fixes(&cx.abbrevs)
}

/// True for a hand instance whose head stands for any type of its class: its self type is a
/// variable, or an associated type of one (Iterator (IntoIterator.IntoIter S) under the bound
/// IntoIterator.Pinned S T). Lean takes it only where the goal is that variable or projection,
/// never at a type that names an impl.
fn any_type_head(cx: &Cx<'_, '_>, head: &Term, vars: usize) -> bool {
    let Term::App(_, args) = head else {
        return true;
    };
    let Some(first) = args.first() else {
        return false;
    };
    let classes = cx.class_names.borrow().clone();
    let w = World {
        abbrevs: &cx.abbrevs,
        classes: &classes,
        rigid: &[],
    };
    let mut fresh = vars;
    matches!(w.renamed(first, 0, &mut fresh), Term::Var(_))
}

/// True when Lean could take an instance with this head, over vars variables, at goal.
fn meets_goal(cx: &Cx<'_, '_>, goal: &str, head: &Term, vars: usize) -> bool {
    let classes = cx.class_names.borrow().clone();
    let mut v = Vars::new(&[]);
    let t = parse(goal, &mut v);
    let mut names = Vec::new();
    constants(&t, &mut names);
    let fixed = World {
        abbrevs: &cx.abbrevs,
        classes: &classes,
        rigid: &names,
    };
    let mut fresh = v.fresh;
    let g = fixed.renamed(&t, 0, &mut fresh);
    let mut after = fresh + vars;
    let h = fixed.renamed(head, fresh, &mut after);
    Subst::default().unify(&g, &h)
}

/// The named hand instances of default priority whose head meets the goal text, each with its
/// instance binders at the goal: a binder with a part the goal does not fix has _ there. An
/// instance at a bare variable (`[Awaitable F] : Destruct F`) stands for no type of its own
/// and is left out.
pub fn hand_matches(cx: &Cx<'_, '_>, goal: &str) -> Vec<(String, Vec<String>)> {
    matches_at(cx, goal, false)
}

/// hand_matches, with the instances of low priority too when low holds: a use that binds an
/// instance by name (NAMED) takes its binders whatever its priority.
pub fn matches_at(cx: &Cx<'_, '_>, goal: &str, low: bool) -> Vec<(String, Vec<String>)> {
    let classes = cx.class_names.borrow().clone();
    let mut v = Vars::new(&[]);
    let t = parse(goal, &mut v);
    let mut names = Vec::new();
    constants(&t, &mut names);
    let w = World {
        abbrevs: &cx.abbrevs,
        classes: &classes,
        rigid: &names,
    };
    let class = class_of(&t).map(str::to_string);
    let mut out = Vec::new();
    // The class itself is no associated type, whatever its name: only its arguments unfold.
    let args_renamed = |t: &Term, by: usize, fresh: &mut usize| -> Term {
        match t {
            Term::App(c, args) => Term::App(
                c.clone(),
                args.iter().map(|a| w.renamed(a, by, fresh)).collect(),
            ),
            Term::Var(_) => w.renamed(t, by, fresh),
        }
    };
    for h in cx
        .hand_heads
        .iter()
        .filter(|h| (low || !h.low) && class_of(&h.head).map(str::to_string) == class)
    {
        let Some(name) = &h.name else { continue };
        if matches!(&h.head, Term::App(_, args) if matches!(args.first(), Some(Term::Var(_)))) {
            continue;
        }
        let mut fresh = v.fresh;
        let g = args_renamed(&t, 0, &mut fresh);
        let base = fresh;
        let mut after = fresh + h.vars;
        let head = args_renamed(&h.head, base, &mut after);
        // An associated type of a class is any type here, as at a bare variable.
        if matches!(&head, Term::App(_, args) if matches!(args.first(), Some(Term::Var(_)))) {
            continue;
        }
        let mut s = Subst::default();
        if !s.unify(&g, &head) {
            continue;
        }
        let binders = h
            .binders
            .iter()
            .map(|b| {
                let b = w.renamed(b, base, &mut after);
                show_resolved(&s, &b)
            })
            .collect();
        out.push((name.clone(), binders));
    }
    out
}

/// A term with the substitution applied, a variable left open written _.
fn show_resolved(s: &Subst, t: &Term) -> String {
    fn go(s: &Subst, t: &Term) -> Term {
        match s.walk(t) {
            Term::Var(_) => Term::App("_".into(), Vec::new()),
            Term::App(f, args) => Term::App(f, args.iter().map(|a| go(s, a)).collect()),
        }
    }
    show(&go(s, t))
}

/// True when two type texts are the same Lean type once abbreviations unfold.
pub fn same_type(cx: &Cx<'_, '_>, a: &str, b: &str) -> bool {
    let classes = cx.class_names.borrow().clone();
    let mut v = Vars::new(&[]);
    let (ta, tb) = (parse(a, &mut v), parse(b, &mut v));
    if v.fresh != 0 {
        return false;
    }
    // The constants of both are fixed types: an associated type of them stays as it is.
    let mut names = Vec::new();
    constants(&ta, &mut names);
    constants(&tb, &mut names);
    let w = World {
        abbrevs: &cx.abbrevs,
        classes: &classes,
        rigid: &names,
    };
    fn open(t: &Term) -> bool {
        match t {
            Term::Var(_) => true,
            Term::App(_, args) => args.iter().any(open),
        }
    }
    let mut fresh = 0;
    let na = w.renamed(&ta, 0, &mut fresh);
    let nb = w.renamed(&tb, 0, &mut fresh);
    na == nb && !open(&na)
}
