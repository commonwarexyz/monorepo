//! The instance binders of generated definitions and instances, as text that a crate which
//! imports this one reads back.
//!
//! ```text
//!  crate A (extracted first)                   crate B (imports A)
//!  def f {B} [Destruct B] ..                   calls f (B := Blob E)
//!  reqs.txt: fn  f  (t <Destruct> (P 0 B))  -> decoded, B replaced by Blob E,
//!                                              resolved like a binder of a local callee
//! ```
//!
//! A binder is a trait reference over the generic parameters of its item. An item is named
//! by its crate name and its def path, one segment per step with its disambiguator:
//!
//! ```text
//!  commonware_codec/t.codec/t.EncodeSize        trait EncodeSize in module codec
//!  core/t.slice/t.index/impl#3                   the fourth impl in core::slice::index
//! ```
//!
//! The def path hash is not written. Cargo gives a workspace crate a stable crate id that
//! depends on the path of the workspace, and every half of the hash depends on that id. The
//! reader recomputes the hash from the path and the crate id of its own compilation, the way
//! rustc does, and the writer checks that this gives back the item. A type that this format
//! cannot write makes the whole entry unusable, and a call of that item from another crate
//! is then a hard error.

use rustc_data_structures::stable_hash::StableHasher;
use rustc_hashes::Hash64;
use rustc_hir::{
    def_id::{CrateNum, DefId, LOCAL_CRATE},
    definitions::{DefPathData, DisambiguatedDefPathData},
};
use rustc_middle::ty::{self, GenericArg, GenericArgKind, Ty, TyCtxt};
use rustc_span::def_id::DefPathHash;
use std::hash::Hash;

/// The entry of an item whose binders cannot be written.
pub const UNKNOWN: &str = "?";

/// One segment of a def path as a word, or None for a kind of segment this format does not
/// name.
fn segment_text(d: &DisambiguatedDefPathData) -> Option<String> {
    use DefPathData::*;
    let text = match d.data {
        TypeNs(n) => format!("t.{}", name_text(n.as_str())),
        ValueNs(n) => format!("v.{}", name_text(n.as_str())),
        MacroNs(n) => format!("m.{}", name_text(n.as_str())),
        AnonAssocTy(n) => format!("a.{}", name_text(n.as_str())),
        Impl => "impl".to_string(),
        ForeignMod => "extern".to_string(),
        Ctor => "ctor".to_string(),
        AnonConst => "const".to_string(),
        OpaqueTy => "opaque".to_string(),
        Closure => "closure".to_string(),
        _ => return None,
    };
    Some(if d.disambiguator == 0 {
        text
    } else {
        format!("{text}#{}", d.disambiguator)
    })
}

fn segment_of(text: &str) -> Option<DisambiguatedDefPathData> {
    use DefPathData::*;
    let (head, disambiguator) = match text.rsplit_once('#') {
        Some((h, d)) => (h, d.parse().ok()?),
        None => (text, 0),
    };
    let sym = |n: &str| rustc_span::Symbol::intern(&name_of(n));
    let data = match head.split_once('.') {
        Some(("t", n)) => TypeNs(sym(n)),
        Some(("v", n)) => ValueNs(sym(n)),
        Some(("m", n)) => MacroNs(sym(n)),
        Some(("a", n)) => AnonAssocTy(sym(n)),
        _ => match head {
            "impl" => Impl,
            "extern" => ForeignMod,
            "ctor" => Ctor,
            "const" => AnonConst,
            "opaque" => OpaqueTy,
            "closure" => Closure,
            _ => return None,
        },
    };
    Some(DisambiguatedDefPathData {
        data,
        disambiguator,
    })
}

/// The def path hash of a path in the crate cnum, computed as rustc computes it
/// (DefKey::compute_stable_hash). The writer checks the result for every item it names.
fn path_hash(tcx: TyCtxt<'_>, cnum: CrateNum, path: &[DisambiguatedDefPathData]) -> DefPathHash {
    let id = tcx.stable_crate_id(cnum);
    let mut local = Hash64::new(id.as_u64());
    for d in path {
        let mut hasher = StableHasher::new();
        local.hash(&mut hasher);
        std::mem::discriminant(&d.data).hash(&mut hasher);
        if let Some(name) = d.data.get_opt_name() {
            name.as_str().hash(&mut hasher);
        }
        d.disambiguator.hash(&mut hasher);
        local = hasher.finish();
    }
    DefPathHash::new(id, local)
}

/// The crate path text of an item, or None when a segment cannot be written.
fn path_text(tcx: TyCtxt<'_>, def: DefId) -> Option<String> {
    let mut out = tcx.crate_name(def.krate).to_string();
    for d in &tcx.def_path(def).data {
        out.push('/');
        out.push_str(&segment_text(d)?);
    }
    Some(out)
}

/// The name of an item, or None when it cannot be written or would not be read back as the
/// same item.
fn def_text(tcx: TyCtxt<'_>, def: DefId) -> Option<String> {
    let text = path_text(tcx, def)?;
    (def_of(tcx, &text).ok() == Some(def)).then_some(text)
}

/// The key of an impl in the list of exported binders. Only compared as text, so a segment
/// that the format cannot read back is written in its debug form.
pub fn impl_key(tcx: TyCtxt<'_>, imp: DefId) -> String {
    path_text(tcx, imp)
        .unwrap_or_else(|| format!("{}/{:?}", tcx.crate_name(imp.krate), tcx.def_path(imp).data))
}

fn def_of(tcx: TyCtxt<'_>, text: &str) -> Result<DefId, String> {
    let bad = || format!("bad item name {text}");
    let mut parts = text.split('/');
    let krate = parts.next().ok_or_else(bad)?;
    let path = parts
        .map(segment_of)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(bad)?;
    // Two crates of one name would make the name ambiguous.
    let mut found = std::iter::once(LOCAL_CRATE)
        .chain(tcx.crates(()).iter().copied())
        .filter(|c| tcx.crate_name(*c).as_str() == krate);
    let cnum = found
        .next()
        .ok_or_else(|| format!("crate {krate} of item {text} is not known in this compilation"))?;
    if found.next().is_some() {
        return Err(format!(
            "two crates are named {krate}, so item {text} is ambiguous"
        ));
    }
    tcx.def_path_hash_to_def_id(path_hash(tcx, cnum, &path))
        .ok_or_else(|| format!("item {text} is not known in this compilation"))
}

/// A name as one word. The name of an impl Trait parameter has spaces and brackets in it,
/// and a path segment must not hold the separators / and #.
fn name_text(name: &str) -> String {
    name.replace('%', "%25")
        .replace(' ', "%20")
        .replace('(', "%28")
        .replace(')', "%29")
        .replace('/', "%2F")
        .replace('#', "%23")
        .replace('\t', "%09")
}

fn name_of(text: &str) -> String {
    text.replace("%20", " ")
        .replace("%28", "(")
        .replace("%29", ")")
        .replace("%2F", "/")
        .replace("%23", "#")
        .replace("%09", "\t")
        .replace("%25", "%")
}

fn prim_name(ty: Ty<'_>) -> Option<String> {
    match ty.kind() {
        ty::Bool | ty::Char | ty::Str | ty::Int(_) | ty::Uint(_) | ty::Float(_) => {
            Some(ty.to_string())
        }
        ty::Never => Some("never".to_string()),
        _ => None,
    }
}

fn prim_of<'tcx>(tcx: TyCtxt<'tcx>, name: &str) -> Option<Ty<'tcx>> {
    let t = &tcx.types;
    let all = [
        t.bool, t.char, t.str_, t.i8, t.i16, t.i32, t.i64, t.i128, t.isize, t.u8, t.u16, t.u32,
        t.u64, t.u128, t.usize, t.f32, t.f64,
    ];
    if name == "never" {
        return Some(t.never);
    }
    all.into_iter().find(|ty| ty.to_string() == name)
}

fn args_text<'tcx>(
    tcx: TyCtxt<'tcx>,
    args: impl Iterator<Item = GenericArg<'tcx>>,
) -> Option<String> {
    let mut out = String::new();
    for a in args {
        out.push(' ');
        match a.kind() {
            GenericArgKind::Lifetime(_) => out.push_str("(L)"),
            GenericArgKind::Type(t) => out.push_str(&ty_text(tcx, t)?),
            GenericArgKind::Const(c) => out.push_str(&const_text(tcx, c)?),
        }
    }
    Some(out)
}

fn const_text<'tcx>(tcx: TyCtxt<'tcx>, c: ty::Const<'tcx>) -> Option<String> {
    if let ty::ConstKind::Param(p) = c.kind() {
        return Some(format!("(KP {} {})", p.index, name_text(p.name.as_str())));
    }
    c.try_to_target_usize(tcx).map(|n| format!("(K {n})"))
}

fn ty_text<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<String> {
    if let Some(name) = prim_name(ty) {
        return Some(format!("(p {name})"));
    }
    Some(match ty.kind() {
        ty::Param(p) => format!("(P {} {})", p.index, name_text(p.name.as_str())),
        ty::Adt(adt, args) => format!(
            "(A {}{})",
            def_text(tcx, adt.did())?,
            args_text(tcx, args.iter())?
        ),
        ty::Alias(rigid, alias) => match alias.kind {
            ty::AliasTyKind::Projection { def_id } => {
                let head = if matches!(rigid, ty::IsRigid::Yes) {
                    "J"
                } else {
                    "j"
                };
                format!(
                    "({head} {}{})",
                    def_text(tcx, def_id)?,
                    args_text(tcx, alias.args.iter())?
                )
            }
            _ => return None,
        },
        ty::Tuple(ts) => {
            let mut out = String::from("(T");
            for t in ts.iter() {
                out.push(' ');
                out.push_str(&ty_text(tcx, t)?);
            }
            out + ")"
        }
        ty::Ref(_, inner, m) => format!(
            "({} {})",
            if m.is_mut() { "M" } else { "R" },
            ty_text(tcx, *inner)?
        ),
        ty::Slice(inner) => format!("(S {})", ty_text(tcx, *inner)?),
        ty::Array(inner, len) => {
            format!("(Y {} {})", ty_text(tcx, *inner)?, const_text(tcx, *len)?)
        }
        _ => return None,
    })
}

/// A type as text, or None when it cannot be written.
pub fn encode_ty<'tcx>(tcx: TyCtxt<'tcx>, t: Ty<'tcx>) -> Option<String> {
    ty_text(tcx, t)
}

/// A trait reference as text, or None when one of its types cannot be written.
pub fn encode<'tcx>(tcx: TyCtxt<'tcx>, tr: ty::TraitRef<'tcx>) -> Option<String> {
    Some(format!(
        "(t {}{})",
        def_text(tcx, tr.def_id)?,
        args_text(tcx, tr.args.iter())?
    ))
}

/// A parsed entry: a head word and its parts.
enum Node {
    Word(String),
    List(Vec<Node>),
}

fn parse(text: &str) -> Result<Node, String> {
    fn go(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Result<Node, String> {
        while chars.peek() == Some(&' ') {
            chars.next();
        }
        if chars.peek() == Some(&'(') {
            chars.next();
            let mut parts = Vec::new();
            loop {
                while chars.peek() == Some(&' ') {
                    chars.next();
                }
                match chars.peek() {
                    Some(')') => {
                        chars.next();
                        return Ok(Node::List(parts));
                    }
                    Some(_) => parts.push(go(chars)?),
                    None => return Err("unbalanced binder text".into()),
                }
            }
        }
        let mut word = String::new();
        while let Some(c) = chars
            .peek()
            .copied()
            .filter(|c| *c != ' ' && *c != '(' && *c != ')')
        {
            word.push(c);
            chars.next();
        }
        if word.is_empty() {
            return Err("empty word in binder text".into());
        }
        Ok(Node::Word(word))
    }
    go(&mut text.chars().peekable())
}

fn word(n: &Node) -> Result<&str, String> {
    match n {
        Node::Word(w) => Ok(w),
        Node::List(_) => Err("a word was expected in binder text".into()),
    }
}

fn args_of<'tcx>(tcx: TyCtxt<'tcx>, nodes: &[Node]) -> Result<Vec<GenericArg<'tcx>>, String> {
    let mut out = Vec::new();
    for n in nodes {
        let Node::List(parts) = n else {
            return Err("a list was expected in binder text".into());
        };
        let head = parts.first().map(word).transpose()?.unwrap_or("");
        out.push(match head {
            "L" => tcx.lifetimes.re_erased.into(),
            "K" | "KP" => const_of(tcx, parts)?.into(),
            _ => ty_of(tcx, parts)?.into(),
        });
    }
    Ok(out)
}

fn const_of<'tcx>(tcx: TyCtxt<'tcx>, parts: &[Node]) -> Result<ty::Const<'tcx>, String> {
    let num = |n: &Node| {
        word(n)?
            .parse::<u64>()
            .map_err(|_| "bad number in binder text".to_string())
    };
    match (word(&parts[0])?, parts.len()) {
        ("K", 2) => Ok(ty::Const::from_target_usize(tcx, num(&parts[1])?)),
        ("KP", 3) => Ok(ty::Const::new_param(
            tcx,
            ty::ParamConst::new(
                num(&parts[1])? as u32,
                rustc_span::Symbol::intern(&name_of(word(&parts[2])?)),
            ),
        )),
        _ => Err("bad constant in binder text".into()),
    }
}

fn ty_of<'tcx>(tcx: TyCtxt<'tcx>, parts: &[Node]) -> Result<Ty<'tcx>, String> {
    let head = parts.first().map(word).transpose()?.unwrap_or("");
    let sub = |n: &Node| match n {
        Node::List(p) => ty_of(tcx, p),
        Node::Word(_) => Err("a type was expected in binder text".to_string()),
    };
    Ok(match (head, parts.len()) {
        ("p", 2) => prim_of(tcx, word(&parts[1])?).ok_or("unknown primitive in binder text")?,
        ("P", 3) => {
            let index = word(&parts[1])?
                .parse::<u32>()
                .map_err(|_| "bad parameter index")?;
            Ty::new_param(
                tcx,
                index,
                rustc_span::Symbol::intern(&name_of(word(&parts[2])?)),
            )
        }
        ("A", n) if n >= 2 => {
            let def = def_of(tcx, word(&parts[1])?)?;
            Ty::new_adt(
                tcx,
                tcx.adt_def(def),
                tcx.mk_args(&args_of(tcx, &parts[2..])?),
            )
        }
        ("J" | "j", n) if n >= 2 => {
            let def = def_of(tcx, word(&parts[1])?)?;
            let rigid = if head == "J" {
                ty::IsRigid::Yes
            } else {
                ty::IsRigid::No
            };
            Ty::new_projection_from_args(tcx, rigid, def, tcx.mk_args(&args_of(tcx, &parts[2..])?))
        }
        ("T", _) => Ty::new_tup(
            tcx,
            &parts[1..].iter().map(sub).collect::<Result<Vec<_>, _>>()?,
        ),
        ("R", 2) => Ty::new_imm_ref(tcx, tcx.lifetimes.re_erased, sub(&parts[1])?),
        ("M", 2) => Ty::new_mut_ref(tcx, tcx.lifetimes.re_erased, sub(&parts[1])?),
        ("S", 2) => Ty::new_slice(tcx, sub(&parts[1])?),
        ("Y", 3) => {
            let Node::List(len) = &parts[2] else {
                return Err("bad array length in binder text".into());
            };
            Ty::new_array_with_const_len(tcx, sub(&parts[1])?, const_of(tcx, len)?)
        }
        _ => return Err(format!("unknown type form {head} in binder text")),
    })
}

/// The type that encode_ty wrote.
pub fn decode_ty<'tcx>(tcx: TyCtxt<'tcx>, text: &str) -> Result<Ty<'tcx>, String> {
    let Node::List(parts) = parse(text)? else {
        return Err("bad type text".into());
    };
    ty_of(tcx, &parts)
}

/// The trait reference that encode wrote.
pub fn decode<'tcx>(tcx: TyCtxt<'tcx>, text: &str) -> Result<ty::TraitRef<'tcx>, String> {
    let Node::List(parts) = parse(text)? else {
        return Err("bad binder text".into());
    };
    if parts.len() < 2 || word(&parts[0])? != "t" {
        return Err("bad binder text".into());
    }
    let def = def_of(tcx, word(&parts[1])?)?;
    Ok(ty::TraitRef::new(tcx, def, args_of(tcx, &parts[2..])?))
}
/// Types as text, `(f T1 .. Tn)`, or None when one of them cannot be written.
pub fn encode_tys<'tcx>(tcx: TyCtxt<'tcx>, tys: &[Ty<'tcx>]) -> Option<String> {
    let mut out = String::from("(f");
    for t in tys {
        out.push(' ');
        out.push_str(&ty_text(tcx, *t)?);
    }
    Some(out + ")")
}

/// The types that encode_tys wrote.
pub fn decode_tys<'tcx>(tcx: TyCtxt<'tcx>, text: &str) -> Result<Vec<Ty<'tcx>>, String> {
    let Node::List(parts) = parse(text)? else {
        return Err("bad type list text".into());
    };
    if parts.first().map(word).transpose()? != Some("f") {
        return Err("bad type list text".into());
    }
    parts[1..]
        .iter()
        .map(|n| match n {
            Node::List(p) => ty_of(tcx, p),
            Node::Word(_) => Err("a type was expected in type list text".to_string()),
        })
        .collect()
}

/// An item at generic arguments as text, `(i ITEM A1 .. An)`, or None when it cannot be written.
pub fn encode_item<'tcx>(
    tcx: TyCtxt<'tcx>,
    def: DefId,
    args: ty::GenericArgs<'tcx>,
) -> Option<String> {
    Some(format!(
        "(i {}{})",
        def_text(tcx, def)?,
        args_text(tcx, args.iter())?
    ))
}

/// The item and generic arguments that encode_item wrote.
pub fn decode_item<'tcx>(
    tcx: TyCtxt<'tcx>,
    text: &str,
) -> Result<(DefId, ty::GenericArgs<'tcx>), String> {
    let Node::List(parts) = parse(text)? else {
        return Err("bad item text".into());
    };
    if parts.len() < 2 || word(&parts[0])? != "i" {
        return Err("bad item text".into());
    }
    let def = def_of(tcx, word(&parts[1])?)?;
    Ok((def, tcx.mk_args(&args_of(tcx, &parts[2..])?)))
}
