//! Pass 8: IR to Lean text (DESIGN.md sections 4 and 5, step 8).

use crate::{cx::Cx, ir::*, names::ident, structure::Shape};
use rustc_hir::def_id::DefId;
use rustc_middle::{mir::Local, ty};
use rustc_span::Span;

pub struct Emit<'c, 'a, 'tcx> {
    pub cx: &'c Cx<'a, 'tcx>,
    pub body: &'c Body<'tcx>,
    pub shape: &'c Shape,
    /// Lean name of every local.
    pub names: Vec<String>,
    /// Output lines with their indentation.
    pub lines: Vec<(usize, String)>,
    /// Counter for helper bindings.
    pub fresh: usize,
    /// Extracted items this body refers to, with the generic arguments used.
    pub deps: Vec<(DefId, ty::GenericArgs<'tcx>)>,
    /// Trait obligations this body needs from its caller.
    pub reqs: Vec<ty::TraitRef<'tcx>>,
    /// Local trait impls whose instances this body uses. They must be defined before it.
    pub impl_deps: Vec<DefId>,
    /// Argument positions of the call being emitted whose value comes back by convention.
    /// The first flag says that the write-back of the call goes through a handle argument, the
    /// second that the argument is a callable without state wrapped as an FnSt (ir.rs of_fn).
    pub extra: (Vec<usize>, bool, bool),
    /// Set while the generic arguments of a closure of this function are written: the
    /// type parameters that the types of its captures mention.
    pub name_synthetic: Option<Vec<u32>>,
    /// The Lean result type of the function, including returned &mut parameters.
    pub ret_ty: String,
    pub tenv: ty::TypingEnv<'tcx>,
    /// Set while the obligations of a parameter of a class are resolved: the instance passed
    /// for the class fixes them, so they are not bound.
    pub pinned: bool,
    /// The instances that the head of the next call binds with letI (overlap.rs HeadGroup).
    pub binds: Vec<crate::overlap::Bind<'tcx>>,
    /// The depth that the obligations resolved now start at: those of a binder of a
    /// destructor are below it (destructs.rs bind).
    pub depth_base: usize,
    /// How the callee whose binders are being asked for takes the bound of a binder that fixes
    /// associated types: Some(true) as the class Pinned of the bound (emit_fn.rs pinned),
    /// Some(false) as the class of the bound, None when that is not known (a definition of an
    /// imported crate, whose list of binders does not say).
    pub pin_bound: Option<bool>,
    /// The goals of the call being emitted that a binder of the definition gives. No letI of
    /// the call may meet them.
    pub binder_goals: Vec<ty::TraitRef<'tcx>>,
    /// The lent that the coroutine value being emitted takes (emit_body.rs lent_arg_for).
    pub lent_arg: Option<String>,
    /// The lent of the call being emitted. A head that a letI binds takes it inside the letI
    /// (emit_body.rs callee_head): Lean elaborates that term with lent at its default.
    pub call_lent: Option<String>,
    /// The sizes in bytes that the head of the call being emitted binds for the binders of its
    /// generated callee (exact.rs size_need), and whether a call head is being emitted.
    pub size_lets: Vec<(ty::Ty<'tcx>, u64)>,
    pub in_head: bool,
    /// The cleanups of the unwind edge of the next statement (ir.rs StmtKind::Unwind), as a
    /// Lean list, until that statement takes them.
    pub unwind: Option<String>,
    /// The await that the returned value goes into, for a result written impl Future whose
    /// hidden type is a data type (poll.rs returned_future), or PollOut.ofPoll for a poll that
    /// hands back its state (poll.rs hands_back).
    pub ret_wrap: Option<String>,
    /// The hand-back sites of a body that hands back its state (poll.rs hand_back_plan).
    pub plan: Option<std::collections::BTreeMap<(usize, usize), crate::poll::SelfAt>>,
    /// The handler of the site being emitted: its binding becomes M.handBack (emit_body.rs).
    pub hand: Option<String>,
    /// The loops around the statements being emitted, outermost first (emit_body.rs block).
    pub ctx_now: Vec<usize>,
    /// A poll whose outcome is checked once the write-backs after it ran (emit_body.rs): the
    /// place the outcome goes to, the name that holds it, the cleanups of the site, the check
    /// function and the span of the call.
    pub check: Option<(
        rustc_middle::mir::Place<'tcx>,
        String,
        Option<String>,
        &'static str,
        Span,
    )>,
}

/// True when a source name could equal a name the emitter generates: ret, s, bbN, capN,
/// a crate root, or one letter followed by digits.
fn generated(n: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    n == "ret"
        || n == "s"
        || n.ends_with('_')
        || n.strip_prefix("bb").is_some_and(digits)
        || n.strip_prefix("cap").is_some_and(digits)
        || (n.len() > 1 && n.is_char_boundary(1) && digits(&n[1..]))
}

/// Lean names of the locals: the source name when it is unique, else name_N_ or tN.
pub fn local_names(cx: &Cx<'_, '_>, body: &Body<'_>) -> Vec<String> {
    // Roots of generated names. A local with one of these names would shadow them: every
    // crate name starts a dotted item name, and the rest are Core and Lean names in the output.
    let mut taken: Vec<String> = [
        "pure", "massert", "rustLoop", "some", "none", "M", "Sum", "Array", "Option", "Unit",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    taken.push(
        cx.tcx
            .crate_name(rustc_span::def_id::LOCAL_CRATE)
            .to_string(),
    );
    taken.extend(
        cx.tcx
            .crates(())
            .iter()
            .map(|c| cx.tcx.crate_name(*c).to_string()),
    );
    // A reference local never becomes a Lean variable, so its name does not count as taken.
    let is_var = |i: usize, l: &LocalInfo<'_>| {
        crate::types::mut_pointee(l.ty).is_none()
            || i <= body.arg_count
            || l.lean_ty.is_some()
            || body.caps.iter().any(|c| c.as_usize() == i)
    };
    let named: Vec<&String> = body
        .locals
        .iter()
        .enumerate()
        .filter(|(i, l)| is_var(*i, l))
        .filter_map(|(_, l)| l.name.as_ref())
        .collect();
    // A reference local can still be named in the output, as the region a write-back reads.
    // It always takes the indexed form, so that it never shares the name of a variable:
    // let buf = UninitSlice::new(buf) makes buf_N_ of the reference.
    let unique = |i: usize, l: &LocalInfo<'_>, n: &String| {
        is_var(i, l) && named.iter().filter(|m| **m == n).count() == 1
    };
    body.locals
        .iter()
        .enumerate()
        .map(|(i, l)| match &l.name {
            _ if i == 0 => "ret".to_string(),
            None if body.caps.iter().any(|c| c.as_usize() == i) => {
                format!(
                    "cap{}",
                    body.caps
                        .iter()
                        .position(|c| c.as_usize() == i)
                        .expect("cap")
                )
            }
            Some(n) if unique(i, l, n) && !taken.contains(n) && !generated(n) => ident(n),
            // The index makes the name unique. The underscore form is never generated.
            Some(n) => format!("{n}_{i}_"),
            None => format!("t{i}"),
        })
        .collect()
}

impl<'c, 'a, 'tcx> Emit<'c, 'a, 'tcx> {
    pub fn line(&mut self, indent: usize, text: impl Into<String>) {
        self.lines.push((indent, text.into()));
    }

    pub fn tmp(&mut self, prefix: &str) -> String {
        self.fresh += 1;
        format!("{prefix}{}", self.fresh)
    }

    pub fn local_ty(&self, l: Local, span: Span) -> Res<String> {
        let info = &self.body.locals[l.as_usize()];
        match &info.lean_ty {
            Some(t) => Ok(t.clone()),
            None => self.cx.ty(info.ty, span),
        }
    }

    /// Projection of component i out of an n-tuple, which is a right-nested product.
    pub fn tuple_proj(base: &str, i: usize, n: usize) -> String {
        if n == 1 {
            return base.to_string();
        }
        let mut s = base.to_string();
        for _ in 0..i {
            s.push_str(".2");
        }
        if i + 1 < n {
            s.push_str(".1");
        }
        s
    }

    /// The Lean constructor of a variant and its field count.
    pub fn ctor(
        &self,
        adt: ty::AdtDef<'tcx>,
        variant: rustc_abi::VariantIdx,
        span: Span,
    ) -> Res<(String, usize)> {
        let v = adt.variant(variant);
        self.cx.open_adts.borrow_mut().insert(adt.did());
        let path = crate::names::rust_path(&crate::names::path(self.cx.tcx, adt.did())?);
        let name = match (path.as_str(), v.name.as_str()) {
            ("core::option::Option", "Some") => "some".to_string(),
            ("core::option::Option", "None") => "none".to_string(),
            _ => {
                // Naming the type also queues or records it.
                self.cx.ty_in(
                    self.cx
                        .tcx
                        .type_of(adt.did())
                        .instantiate_identity()
                        .skip_normalization(),
                    span,
                )?;
                format!(
                    "{}.{}",
                    self.cx.lean_name(adt.did())?,
                    ident(v.name.as_str())
                )
            }
        };
        Ok((name, v.fields.len()))
    }
}

/// The Lean field name of a struct field. Tuple struct fields are _0, _1 and so on.
pub fn field_ident(name: &str) -> String {
    if name.starts_with(|c: char| c.is_ascii_digit()) {
        format!("_{name}")
    } else {
        ident(name)
    }
}
