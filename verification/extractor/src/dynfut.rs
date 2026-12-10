//! Stored futures: an async block that a function boxes and unsizes to dyn Future is data,
//! its code and its captures (Core/DynFut.lean), so that a cell of the world can hold it.
//!
//! In a function that the targets key dyn_futures selects, every dyn Future of the crate is
//! Commonware.DynFut X (types.rs), and the block becomes that data where it is made:
//!
//! ```text
//!  Rust                                       Lean
//!  let b = async move { .. c1 .. c2 .. };     let b := DynFut.mk "f.closure_0" (Cell.enc (c1, c2))
//!  let p = Box::pin(b);                       let p := b
//!  let d = p as Pin<Box<dyn Future<..>>>;     let d := p
//!  d.await                                    DynFut.await d
//!  drop(d)                                    DynFut.drop d     (the cleanups it owes there)
//! ```
//!
//! The code names the body of the block in the table of its output type, which ends the
//! generated file (tables): DynTable.body code env decodes the captures and runs the body, the
//! one the block would run. Every definition that names DynFut X takes [DynTable X].
//!
//! FutureExt::boxed of an async block made in the same body is the same data: the box and the
//! unsizing happen inside futures.
//!
//! Refused, each where it occurs: an unsizing to dyn Future of anything but an async block made
//! in the same body and boxed with Box::pin or FutureExt::boxed, in a function that dyn_futures
//! does not select, or of a block whose captures or parent mention a type parameter (rustc has a
//! vtable per instantiation, and one table is generated per output type). A call of a hand
//! model whose own signature returns a dyn future is refused too: the model returns a program.
//! A capture without a Cell instance is refused by cells.rs. A stored body that needs a table
//! itself is refused when the tables are written (the table would be recursive).

use crate::{cx::Cx, ir::*};
use rustc_hir::def_id::DefId;
use rustc_middle::{
    mir::{AggregateKind, CastKind, Local, Operand, Rvalue},
    ty::{self, TypeVisitableExt, adjustment::PointerCoercion},
};
use rustc_span::Span;

/// The body of a stored future that a table runs: its code, the head of its Lean definition,
/// the Lean types of its captures and of its output.
pub struct DynCode {
    pub code: String,
    pub head: String,
    pub caps: Vec<String>,
    pub out: String,
}

/// Box::pin, by the paths of its impl (the impl for the global allocator is Box_Global).
const BOX_PIN: &[&str] = &["alloc::boxed::Box::pin", "alloc::boxed::Box_Global::pin"];

/// The provided methods of FutureExt that box a future and unsize it to dyn Future.
const BOXED: &[&str] = &[
    "futures_util::future::future::FutureExt::boxed",
    "futures_util::future::future::FutureExt::boxed_local",
];

/// True for the Rust type of a stored future, in a crate that makes them.
pub fn stored<'tcx>(cx: &Cx<'_, 'tcx>, ty: ty::Ty<'tcx>) -> bool {
    !cx.cfg.dyn_futures.is_empty()
        && matches!(ty.kind(), ty::Dynamic(..))
        && cx.future_output(ty).is_some()
}

/// The one statement that writes local l, by block and index.
fn definition(body: &Body<'_>, l: Local) -> Option<(usize, usize)> {
    let mut found = None;
    for (b, blk) in body.blocks.iter().enumerate() {
        for (k, s) in blk.stmts.iter().enumerate() {
            let dest = match &s.kind {
                StmtKind::Assign(d, _) | StmtKind::Call { dest: d, .. } => *d,
                _ => continue,
            };
            if dest.as_local() == Some(l) {
                if found.is_some() {
                    return None;
                }
                found = Some((b, k));
            }
        }
    }
    found
}

/// The statement that makes the value of l, past moves from other locals, which go to chain
/// with l.
fn source(body: &Body<'_>, mut l: Local, chain: &mut Vec<Local>) -> Option<(usize, usize)> {
    loop {
        chain.push(l);
        let (b, k) = definition(body, l)?;
        match &body.blocks[b].stmts[k].kind {
            StmtKind::Assign(
                _,
                Rv::Use(Operand::Move(p)) | Rv::Mir(Rvalue::Use(Operand::Move(p), ..)),
            ) if p.projection.is_empty() => l = p.local,
            _ => return Some((b, k)),
        }
    }
}

/// Where a stored future is made: the unsizing cast of a local that holds the box of an async
/// block, or FutureExt::boxed of a local that holds an async block.
enum Site {
    Cast(Local),
    Boxed(Local),
}

/// Makes each async block that this body unsizes to dyn Future a stored future.
pub fn run<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    if cx.cfg.dyn_futures.is_empty() {
        return Ok(());
    }
    let tcx = cx.tcx;
    let root = tcx.typeck_root_def_id(body.def_id);
    let selected = crate::names::path(tcx, root)
        .is_ok_and(|p| crate::config::any_glob(&cx.cfg.dyn_futures, &crate::names::rust_path(&p)));
    let path_of = |def: DefId| {
        crate::names::path(tcx, def)
            .map(|x| crate::names::rust_path(&x))
            .unwrap_or_else(|_| tcx.def_path_str(def))
    };
    let mut sites: Vec<(usize, usize, Site, Span, ty::Ty<'tcx>)> = Vec::new();
    let mut again: Vec<(usize, usize)> = Vec::new();
    for (b, blk) in body.blocks.iter().enumerate() {
        for (k, s) in blk.stmts.iter().enumerate() {
            match &s.kind {
                StmtKind::Assign(
                    _,
                    Rv::Mir(Rvalue::Cast(
                        CastKind::PointerCoercion(PointerCoercion::Unsize, _),
                        op,
                        to,
                    )),
                ) => {
                    let target = crate::types::peel(*to);
                    if !stored(cx, target) {
                        continue;
                    }
                    // A stored future that is already dyn, unsized again to a shorter lifetime or
                    // to fewer auto traits, is the same data.
                    if stored(cx, crate::types::peel(body.operand_ty(tcx, op))) {
                        again.push((b, k));
                        continue;
                    }
                    if !selected {
                        return cx.err(s.span, "an unsizing to dyn Future in a function that the targets key dyn_futures does not select");
                    }
                    let Some(p) = op
                        .place()
                        .filter(|_| matches!(op, Operand::Move(_)))
                        .and_then(|p| p.as_local())
                    else {
                        return cx.err(
                            s.span,
                            "an unsizing to dyn Future of a value that is not a local moved there",
                        );
                    };
                    sites.push((b, k, Site::Cast(p), s.span, target));
                }
                StmtKind::Call {
                    dest,
                    func: Callee::Fn(def, _),
                    args,
                    ..
                } => {
                    let target = crate::types::peel(body.place_ty(tcx, *dest).ty);
                    if !stored(cx, target) {
                        continue;
                    }
                    let path = path_of(*def);
                    if BOXED.contains(&path.as_str()) {
                        if !selected {
                            return cx.err(s.span, "a FutureExt::boxed to dyn Future in a function that the targets key dyn_futures does not select");
                        }
                        let Some(q) = (match args.as_slice() {
                            [Operand::Move(q)] => q.as_local(),
                            _ => None,
                        }) else {
                            return cx.err(
                                s.span,
                                "a FutureExt::boxed of a value that is not a local moved there",
                            );
                        };
                        sites.push((b, k, Site::Boxed(q), s.span, target));
                        continue;
                    }
                    // A hand model whose result is a dyn future by its own signature returns a
                    // program, which is not the data of a stored future.
                    let own = tcx
                        .fn_sig(*def)
                        .instantiate_identity()
                        .skip_binder()
                        .output();
                    if !cx.is_generated(*def)?
                        && matches!(crate::types::peel(own).kind(), ty::Dynamic(..))
                    {
                        return cx.err(s.span, format!("a dyn future that {path} makes: only an async block boxed in this body is a stored future"));
                    }
                }
                _ => {}
            }
        }
    }
    for (b, k) in again {
        let s = &mut body.blocks[b].stmts[k];
        let StmtKind::Assign(d, Rv::Mir(Rvalue::Cast(_, op, _))) = &s.kind else {
            unreachable!("checked above")
        };
        s.kind = StmtKind::Assign(*d, Rv::Use(op.clone()));
    }
    for (b, k, site, span, target) in sites {
        let refuse = |what: &str| {
            cx.err(span, format!("an unsizing to dyn Future of {what}: only an async block made in this body and boxed with Box::pin or FutureExt::boxed is a stored future"))
        };
        let mut chain = Vec::new();
        // The local that holds the async block, and the box it is pinned in for a cast.
        let (q, pinned) = match site {
            Site::Boxed(q) => (q, None),
            Site::Cast(p) => {
                // p = Box::pin(move q), past moves.
                let Some((pb, pk)) = source(body, p, &mut chain) else {
                    return refuse("a value written more than once or not here");
                };
                let q = match &body.blocks[pb].stmts[pk].kind {
                    StmtKind::Call {
                        func: Callee::Fn(def, _),
                        args,
                        ..
                    } if BOX_PIN.contains(&path_of(*def).as_str()) && args.len() == 1 => {
                        match &args[0] {
                            Operand::Move(q) if q.as_local().is_some() => {
                                q.as_local().expect("checked")
                            }
                            _ => return refuse("a box of a value that is not a local moved there"),
                        }
                    }
                    StmtKind::Call {
                        func: Callee::Fn(def, _),
                        ..
                    } => {
                        return refuse(&format!(
                            "a value that {} makes, not Box::pin",
                            path_of(*def)
                        ));
                    }
                    _ => return refuse("a value that is not made by Box::pin"),
                };
                (q, Some((p, pb, pk)))
            }
        };
        // q = the async block, past moves.
        let Some((qb, qk)) = source(body, q, &mut chain) else {
            return refuse("a value written more than once or not here");
        };
        let StmtKind::Assign(_, Rv::Mir(Rvalue::Aggregate(kind, _))) =
            &body.blocks[qb].stmts[qk].kind
        else {
            return refuse("a future that is not an async block");
        };
        let AggregateKind::Coroutine(def, cargs) = **kind else {
            return refuse("a future that is not an async block");
        };
        let co = cargs.as_coroutine();
        if co.parent_args().iter().any(|a| a.has_param())
            || co.upvar_tys().iter().any(|t| t.has_param())
        {
            return cx.err(span, "a stored future whose captures or function mention a type parameter: rustc has one vtable per instantiation, and one table per output type is generated");
        }
        let out = cx
            .future_output(target)
            .expect("a stored future has an output");
        let out = cx.ty_in(out, span)?;
        let mut caps = Vec::new();
        for t in co.upvar_tys() {
            crate::cells::require(cx, t, span)?;
            caps.push(cx.ty_in(t, span)?);
        }
        cx.dyn_blocks.borrow_mut().insert(def, (out.clone(), caps));
        let lean = format!("(Commonware.DynFut {out})");
        for l in &chain {
            body.locals[l.as_usize()].lean_ty = Some(lean.clone());
        }
        // The box and the cast, or the call of boxed, are moves of the data.
        let at = match pinned {
            Some((p, pb, pk)) => {
                let s = &mut body.blocks[pb].stmts[pk];
                let StmtKind::Call { dest, .. } = &s.kind else {
                    unreachable!("checked above")
                };
                s.kind = StmtKind::Assign(*dest, Rv::Use(Operand::Move(q.into())));
                let s = &mut body.blocks[b].stmts[k];
                let StmtKind::Assign(d, _) = &s.kind else {
                    unreachable!("checked above")
                };
                s.kind = StmtKind::Assign(*d, Rv::Use(Operand::Move(p.into())));
                continue;
            }
            None => &mut body.blocks[b].stmts[k],
        };
        let StmtKind::Call { dest, .. } = &at.kind else {
            unreachable!("checked above")
        };
        at.kind = StmtKind::Assign(*dest, Rv::Use(Operand::Move(q.into())));
    }
    Ok(())
}

/// The value of an async block where it is made, when it is a stored future: its code and its
/// encoded captures. head is the Lean head of its body, args the captured values. The body
/// goes to the table of its output type.
pub fn made(
    cx: &Cx<'_, '_>,
    def: DefId,
    head: &str,
    args: &[String],
    lent: bool,
    span: Span,
) -> Res<Option<String>> {
    let Some((out, caps)) = cx.dyn_blocks.borrow().get(&def).cloned() else {
        return Ok(None);
    };
    if lent {
        return cx.err(span, "a stored future that takes the drops of its maker as lent: it outlives the body that would run them");
    }
    let code = head.to_string();
    if !cx.dyn_codes.borrow().iter().any(|c| c.code == code) {
        cx.dyn_codes.borrow_mut().push(DynCode {
            code: code.clone(),
            head: head.to_string(),
            caps,
            out,
        });
    }
    let env = match args {
        [] => "()".to_string(),
        [one] => one.clone(),
        _ => format!("({})", args.join(", ")),
    };
    Ok(Some(format!(
        "(Commonware.DynFut.mk {code:?} (Commonware.Cell.enc {env}))"
    )))
}

/// The binders of the tables that a definition with this text needs: [DynTable X] for each
/// output type X of a stored future it names, and for each one that the drop of a local data
/// type it names may drop. Over-approximating is harmless: a theorem passes the generated table.
pub fn table_binders(cx: &Cx<'_, '_>, text: &str) -> Vec<String> {
    let mut outs: Vec<String> = Vec::new();
    if cx.cfg.dyn_futures.is_empty() {
        return outs;
    }
    let mut add = |x: &str| {
        if !outs.iter().any(|o| o == x) {
            outs.push(x.to_string());
        }
    };
    const HEAD: &str = "(Commonware.DynFut ";
    let mut rest = text;
    while let Some(i) = rest.find(HEAD) {
        rest = &rest[i + HEAD.len()..];
        if let Some(x) = closed(rest) {
            add(x);
        }
    }
    for (name, needs) in held(cx).iter() {
        if mentions(text, name) {
            needs.iter().for_each(|x| add(x));
        }
    }
    outs.into_iter()
        .map(|x| format!("Commonware.DynTable {x}"))
        .collect()
}

/// The text up to the parenthesis that closes one already open.
fn closed(text: &str) -> Option<&str> {
    let mut depth = 1usize;
    for (i, c) in text.char_indices() {
        match c {
            '(' => depth += 1,
            ')' if depth == 1 => return Some(&text[..i]),
            ')' => depth -= 1,
            '\n' => return None,
            _ => {}
        }
    }
    None
}

/// True when text names the Lean name as a whole name, or a member of it (name.instDestruct).
fn mentions(text: &str, name: &str) -> bool {
    let inner = |c: char| c.is_alphanumeric() || matches!(c, '_' | '\'' | '\u{ab}' | '\u{bb}');
    text.match_indices(name).any(|(i, _)| {
        let before = text[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !inner(c) && c != '.');
        let after = text[i + name.len()..]
            .chars()
            .next()
            .is_none_or(|c| !inner(c));
        before && after
    })
}

/// The local data types whose drop may drop a stored future, by Lean name, each with the Lean
/// output types of those futures: the ones its fields hold by value, through any data type.
fn held<'c>(cx: &'c Cx<'_, '_>) -> std::cell::Ref<'c, Vec<(String, Vec<String>)>> {
    if cx.dyn_held.borrow().is_none() {
        let tcx = cx.tcx;
        let mut found = Vec::new();
        for local in tcx.hir_crate_items(()).definitions() {
            if !matches!(
                tcx.def_kind(local),
                rustc_hir::def::DefKind::Struct
                    | rustc_hir::def::DefKind::Enum
                    | rustc_hir::def::DefKind::Union
            ) {
                continue;
            }
            let def = local.to_def_id();
            let mut needs = Vec::new();
            owned_outputs(
                cx,
                tcx.type_of(def).instantiate_identity().skip_normalization(),
                &mut Vec::new(),
                &mut needs,
            );
            if let (false, Ok(name)) = (needs.is_empty(), cx.lean_name(def)) {
                found.push((name, needs));
            }
        }
        *cx.dyn_held.borrow_mut() = Some(found);
    }
    std::cell::Ref::map(cx.dyn_held.borrow(), |h| {
        h.as_ref().expect("computed above")
    })
}

/// The Lean output types of the stored futures a value of ty holds by value. References and
/// pointers hold nothing the value drops.
fn owned_outputs<'tcx>(
    cx: &Cx<'_, 'tcx>,
    ty: ty::Ty<'tcx>,
    stack: &mut Vec<DefId>,
    out: &mut Vec<String>,
) {
    match ty.kind() {
        ty::Dynamic(..) if stored(cx, ty) => {
            if let Some(Ok(x)) = cx
                .future_output(ty)
                .map(|o| cx.ty_in(o, rustc_span::DUMMY_SP))
            {
                if !out.contains(&x) {
                    out.push(x);
                }
            }
        }
        ty::Adt(adt, args) => {
            if adt.did().is_local() && !stack.contains(&adt.did()) {
                stack.push(adt.did());
                for f in adt.all_fields() {
                    owned_outputs(
                        cx,
                        cx.tcx
                            .type_of(f.did)
                            .instantiate(cx.tcx, args)
                            .skip_normalization(),
                        stack,
                        out,
                    );
                }
                stack.pop();
            }
            args.types().for_each(|t| owned_outputs(cx, t, stack, out));
        }
        ty::Tuple(ts) => ts.iter().for_each(|t| owned_outputs(cx, t, stack, out)),
        ty::Array(t, _) | ty::Slice(t) => owned_outputs(cx, *t, stack, out),
        _ => {}
    }
}

/// The table of each output type, after every definition: the body of each code, with its
/// captures decoded. A code the table does not hold is a future made outside the crate, such as
/// a caller's that reaches a selected function as a dyn Future: it runs DynFut.foreign
/// (Core/DynFut.lean), the body of a future the model does not know. A body that needs a table
/// itself is refused: the table would name itself.
pub fn tables(cx: &Cx<'_, '_>, krate: &str, needs: &dyn Fn(&str) -> bool) -> Res<String> {
    let codes = cx.dyn_codes.borrow();
    let mut outs: Vec<&String> = Vec::new();
    for c in codes.iter() {
        if needs(&c.head) {
            return Err(format!(
                "the stored future {} awaits, polls or drops a stored future itself: its table would name itself",
                c.code
            ));
        }
        if !outs.contains(&&c.out) {
            outs.push(&c.out);
        }
    }
    let mut text = String::new();
    for (n, out) in outs.iter().enumerate() {
        text.push_str(&format!("\ninstance {krate}.dynTable_{n} : Commonware.DynTable {out} where\n  body code env := match code with\n"));
        for c in codes.iter().filter(|c| c.out == **out) {
            let vars: Vec<String> = (0..c.caps.len()).map(|i| format!("c{i}")).collect();
            let (ty, pat) = match c.caps.len() {
                0 => ("Unit".to_string(), "()".to_string()),
                1 => (c.caps[0].clone(), vars[0].clone()),
                _ => (
                    format!("({})", c.caps.join(" \u{d7} ")),
                    format!("({})", vars.join(", ")),
                ),
            };
            let call = if vars.is_empty() {
                c.head.clone()
            } else {
                format!("{} {}", c.head, vars.join(" "))
            };
            text.push_str(&format!("    | {:?} => match Commonware.Cell.dec (T := {ty}) env with\n      | some {pat} => {call}\n      | none => M.unreachable\n", c.code));
        }
        text.push_str("    | other => Commonware.DynFut.foreign other env\n");
    }
    Ok(text)
}
