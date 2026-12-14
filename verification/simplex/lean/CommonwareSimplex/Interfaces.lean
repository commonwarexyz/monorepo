import CommonwareSimplex.EpochBinding
import CommonwareSimplex.CausalAncestry

/-! Consequences of the Rust implementor obligations in `formal/impl-spec.rs`. -/

open Aeneas Aeneas.Std commonware_verification_simplex impl_spec
open formal.claims.inputs formal.environment.model

open impl_spec.guarantees

namespace CommonwareSimplex.InterfaceProof

private theorem result_of {r : Result α} {P : α → Prop} (h : r ⦃ v => P v ⦄) :
    ∃ x, r = .ok x ∧ P x := by cases r <;> simp_all

private theorem position_spec (e : CausalRotatingPrefix) (floor : U64) (offset : Usize) :
    ∃ p, position e floor offset = .ok p ∧
      (∀ l r, p = .Found l r → l = r) := by
  obtain ⟨admit, ha⟩ := history.outputs_admitted_total e.n e.rows.deref e.floor e.payload e.left e.right
  unfold position
  split
  · exact ⟨.Missing, rfl, by simp⟩
  split
  · exact ⟨.Missing, rfl, by simp⟩
  simp only [ha, bind_ok]
  cases admit with
  | false => exact ⟨.Missing, rfl, by simp⟩
  | true =>
    set left := e.left.entries.deref
    set right := e.right.entries.deref
    by_cases hl : offset < left.len
    · by_cases hr : offset < right.len
      · obtain ⟨l, el, vl⟩ := result_of (Slice.index_usize_spec left offset hl)
        obtain ⟨r, er, vr⟩ := result_of (Slice.index_usize_spec right offset hr)
        have il : offset.val < e.left.entries.val.length := by simpa [left, alloc.vec.Vec.deref, Slice.from_val] using hl
        have ir : offset.val < e.right.entries.val.length := by simpa [right, alloc.vec.Vec.deref, Slice.from_val] using hr
        have point := history.outputs_admitted_agreement _ _ _ _ _ _ ha offset.val il ir
        simp [left, right, alloc.vec.Vec.deref, Slice.from_val] at vl vr
        have same : l = r := vl.trans (point.trans vr.symm)
        refine ⟨.Found l.payload r.payload, ?_, ?_⟩
        · simp only [ite_true, hl, hr, el, er, bind_ok]
        · simp [same]
      · have diff : (left.len != right.len) = true := by
          have : left.len ≠ right.len := by intro same; rw [same] at hl; contradiction
          simp [this]
        exact ⟨.Missing, by simp only [ite_true, hl, hr, ite_false, diff], by simp⟩
    · by_cases equal : left.len = right.len
      · have both : (left.len != right.len) = false := by simp [equal]
        by_cases empty : left.len = 0#usize
        · exact ⟨.Missing, by simp only [ite_eq_right hl, both, Bool.false_eq_true, ite_false, ite_eq_left empty, ite_true], by simp⟩
        · obtain ⟨last, es, vs, _⟩ := result_of (Usize.sub_spec (x := left.len) (y := 1#usize) (by scalar_tac))
          obtain ⟨next, en, _, _⟩ := result_of (Usize.sub_spec (x := offset) (y := left.len) (by scalar_tac))
          obtain ⟨o, eo, _⟩ := result_of (Slice.index_usize_spec left last (by change last.val < left.len.val; scalar_tac))
          exact ⟨.Next next o.payload, by simp only [hl, ite_false, both, Bool.false_eq_true, empty,
            es, en, eo, bind_ok, ite_true], by simp⟩
      · have diff : (left.len != right.len) = true := by simp [equal]
        exact ⟨.Missing, by simp only [hl, ite_false, diff, ite_true], by simp⟩

private theorem walk_spec (epochs : Slice CausalRotatingPrefix) (offset : Usize) (floor : U64)
    (i : Usize) : ∃ out, epoch_outputs_at_loop epochs offset floor i = .ok out ∧
      (∀ l r, out = some (l, r) → l = r) := by
  rw [epoch_outputs_at_loop]
  split
  next hi =>
    have hiNat : i.val < epochs.val.length := hi
    obtain ⟨e, he, _⟩ := result_of (Slice.index_usize_spec epochs i hiNat)
    obtain ⟨p, hp, found⟩ := position_spec e floor offset
    cases p with
    | Missing => simp [he, hp, bind_ok]
    | Found l r => simp [he, hp, found l r rfl, bind_ok]
    | Next off boundary =>
      obtain ⟨j, ej, vj⟩ := result_of (Usize.add_spec (x := i) (y := 1#usize)
        (by have := Slice.length_ineq epochs; scalar_tac))
      have hjNat : j.val = i.val + 1 := vj
      simpa [he, hp, ej, bind_ok] using walk_spec epochs off boundary j
  next => simp
termination_by epochs.val.length - i.val
decreasing_by omega

theorem _root_.commonware_verification_simplex.impl_spec.guarantees.multi_epoch_consistency.holds : claim% multi_epoch_consistency := by
  intro genesis epochs offset
  obtain ⟨out, hr, h⟩ := walk_spec epochs offset genesis 0#usize
  cases out with
  | none => simp [multi_epoch_consistency, epoch_outputs_at, hr, bind_ok]
  | some pair =>
    obtain ⟨l,r⟩ := pair
    simp [multi_epoch_consistency, epoch_outputs_at, hr, bind_ok, h l r rfl]

/-- Apply the cross-epoch guarantee to two independently supplied outputs.
The client proves the Rust lookup returned this pair at their common ledger index. -/
theorem epoch_outputs_agree (genesis : U64) (epochs : Slice CausalRotatingPrefix)
    (offset : Usize) (left right : U64)
    (observed : epoch_outputs_at genesis epochs offset = .ok (some (left, right))) : left = right := by
  have checked := multi_epoch_consistency.holds genesis epochs offset
  simpa [multi_epoch_consistency, observed, bind_ok] using checked

noncomputable local instance : DecidableEq Parameters := Classical.decEq _

private theorem parameter_eq (a b : Parameters) :
    Parameters.Insts.CoreCmpPartialEqParameters.eq a b = .ok (decide (a = b)) := by
  classical
  cases a; cases b
  simp [Parameters.Insts.CoreCmpPartialEqParameters.eq]
  split_ifs <;> simp_all

theorem _root_.commonware_verification_simplex.impl_spec.guarantees.epoch_parameter_agreement.holds : claim% epoch_parameter_agreement := by
  intro entry l r
  classical
  cases h : entry.deferred_override <;>
    simp [epoch_parameter_agreement, Entry.binds_engine, Entry.parameters, parameter_eq, h, bind_ok] <;>
    exact fun hl hr => hl.symm.trans hr

private theorem opt_eq (o : Option U64) (x : U64) :
    core.option.Option.Insts.CoreCmpPartialEqOption.eq core.cmp.PartialEqU64 o (some x)
      = .ok (decide (o = some x)) := by
  cases o <;> simp [core.option.Option.Insts.CoreCmpPartialEqOption.eq, core.cmp.PartialEqU64]

theorem _root_.commonware_verification_simplex.impl_spec.guarantees.scheme_upgrade_integrity.holds : claim% scheme_upgrade_integrity := by
  intro old new proof
  cases proof with
  | none =>
    simp [scheme_upgrade_integrity, Authority.allows]
    split_ifs <;> simp_all
  | some p =>
    have spec := U64.checked_add_bv_spec old.epoch 1#u64
    cases h : old.epoch.checked_add 1#u64 with
    | none =>
      simp [scheme_upgrade_integrity, Authority.allows, h, opt_eq, lift]
    | some n =>
      simp [h] at spec
      by_cases hn : n = new.epoch
      · have lt : old.epoch < new.epoch := by scalar_tac
        obtain ⟨d, ed, vd, _⟩ := result_of (U64.sub_spec (x := new.epoch) (y := old.epoch) (by scalar_tac))
        have one : d = 1#u64 := by scalar_tac
        simp [scheme_upgrade_integrity, Authority.allows, h, opt_eq, hn, ed, one, lt, ne_of_lt lt, lift, bind_ok]
        split_ifs <;> simp_all
      · simp [scheme_upgrade_integrity, Authority.allows, h, opt_eq, hn, lift]

theorem _root_.commonware_verification_simplex.impl_spec.guarantees.restart_authority.holds : claim% restart_authority := by
  intro anchor installed c
  simp [restart_authority, Checkpoint.permits_restart]
  split_ifs <;> simp_all <;> scalar_tac

theorem _root_.commonware_verification_simplex.impl_spec.guarantees.sign_verify_agreement.holds : claim% sign_verify_agreement := by
  intro T inst primitive signed full identity total
  obtain ⟨b, hb⟩ := total primitive signed
  cases b <;> by_cases hf : full.transcript = signed <;> by_cases hi : identity.transcript = signed <;>
    simp [sign_verify_agreement, Verification.refines, hb, hf, hi, bind_ok]
  intro f i; simp [f, i]

theorem _root_.commonware_verification_simplex.impl_spec.guarantees.mode_validity.holds : claim% mode_validity := by
  intro s d vote check
  cases h : check.accepted <;>
    simp [mode_validity, VoteWitness.binds_completion, h] <;> split_ifs <;> simp_all <;> omega

theorem _root_.commonware_verification_simplex.impl_spec.guarantees.verification_verdicts.holds : claim% verification_verdicts := by
  intro semantic ra rb a b
  rcases a with _ | ⟨_ | _⟩ <;> rcases b with _ | ⟨_ | _⟩ <;> cases semantic <;> cases ra <;> cases rb <;>
    simp [verification_verdicts, verdict_refines, bind_ok]

theorem _root_.commonware_verification_simplex.impl_spec.guarantees.crash_frontier_safety.holds : claim% crash_frontier_safety := by
  intro r floor
  simp [crash_frontier_safety, Persistence.permits_ack, ReopenedFloor.binds_receipt]
  split_ifs <;> simp_all <;> scalar_tac

theorem _root_.commonware_verification_simplex.impl_spec.guarantees.follower_forkchoice.holds : claim% follower_forkchoice := by
  intro target time block pair
  cases h : block.block_epoch <;> cases v : block.verified <;>
    simp [follower_forkchoice, CertifiedBlock.authorizes, SyncedPair.available, admission_binds_epoch,
      h, v, opt_eq] <;> split_ifs <;> simp_all

theorem _root_.commonware_verification_simplex.impl_spec.guarantees.admitted_epoch_contains_height.holds : claim% admitted_epoch_contains_height := by
  intro A E inst admission height epoch looks ranges _ _ _ configures admits _
  obtain ⟨strategy, hs⟩ := configures admission
  obtain ⟨admitted, ha⟩ := admits admission height epoch
  obtain ⟨row, hr⟩ := looks strategy height
  rcases row with _ | ⟨found, first, last⟩
  · cases admitted <;> simp [admitted_epoch_contains_height, hs, ha, hr, admission_binds_epoch]
  · obtain ⟨own, ho⟩ := ranges strategy found
    obtain ⟨signed, hg⟩ := ranges strategy epoch
    by_cases same : found = epoch
    · subst same
      rw [ho, Result.ok.injEq] at hg; subst hg
      rcases own with _ | ⟨low, high⟩ <;> cases admitted <;>
        simp [admitted_epoch_contains_height, hs, ha, hr, ho, admission_binds_epoch] <;>
        split_ifs <;> simp_all
    · rcases own with _ | ⟨low, high⟩ <;> cases admitted <;>
        simp [admitted_epoch_contains_height, hs, ha, hr, ho, hg, admission_binds_epoch, same] <;>
        split_ifs <;> simp_all

private theorem sat_sub (x y : U64) : (core.num.U64.saturating_sub x y).val = x.val - y.val := by
  change (BitVec.ofNat 64 (max 0 (x.val - y.val))).toNat = _
  simp only [BitVec.toNat_ofNat, Nat.zero_le, max_eq_right]
  apply Nat.mod_eq_of_lt
  have : x.val < 2^64 := x.hBounds
  omega

private theorem service_spec (before target after : U64) :
    services_boundary before target after = .ok (decide
      (if before < target then after.val = before.val + 1 else after = before)) := by
  have spec := U64.checked_add_bv_spec before 1#u64
  by_cases lt : before < target
  · cases h : before.checked_add 1#u64 with
    | none => simp [h] at spec; scalar_tac
    | some n =>
      simp [h] at spec
      by_cases same : n = after <;> simp [services_boundary, lt, h, opt_eq, same, lift] <;> scalar_tac
  · simp [services_boundary, lt]

theorem _root_.commonware_verification_simplex.impl_spec.guarantees.catch_up_deadline.holds : claim% catch_up_deadline := by
  intro before target after rounds
  simp [catch_up_deadline, service_spec, lift]
  split_ifs <;> simp_all [sat_sub] <;> omega

/-- A fixed target is reached within its initial epoch gap in completed service rounds.
The client supplies fair service; rounds may take arbitrarily long in wall-clock time. -/
theorem serviced_rounds_reach_target (state : Nat → U64) (target : U64) (n : Nat)
    (served : ∀ i < n, services_boundary (state i) target (state (i + 1)) = .ok true)
    (enough : target.val - (state 0).val ≤ n) : target.val ≤ (state n).val := by
  have bound (k : Nat) (hk : k ≤ n) :
      target.val - (state k).val ≤ target.val - (state 0).val - k := by
    induction k with
    | zero => simp
    | succ i ih =>
      have prev := ih (by omega)
      have next := served i (by omega)
      rw [service_spec] at next
      by_cases behind : state i < target
      · simp [behind] at next
        omega
      · simp [behind] at next
        have done : target.val ≤ (state i).val := by scalar_tac
        rw [next]
        omega
  have := bound n (by omega)
  omega

theorem _root_.commonware_verification_simplex.impl_spec.guarantees.frame_admissibility.holds : claim% frame_admissibility := by
  intro payload overhead bound sender receiver limit
  have hb := U32.checked_add_bv_spec bound overhead
  have hp := U32.checked_add_bv_spec payload overhead
  cases b : bound.checked_add overhead with
  | none => simp [frame_admissibility, frame_bounds, b, lift]
  | some maxSize =>
    simp [b] at hb
    let fits := payload.val ≤ bound.val ∧ maxSize.val ≤ sender.val ∧ maxSize.val ≤ receiver.val ∧
      sender.val ≤ limit.val ∧ receiver.val ≤ limit.val
    have f : frame_bounds payload overhead bound sender receiver limit = .ok (decide fits) := by
      simp [frame_bounds, fits, b, lift]
      split_ifs <;> simp_all
    by_cases ok : fits
    · obtain ⟨h1,h2,h3,h4,h5⟩ := ok
      cases p : payload.checked_add overhead with
      | none => simp [p] at hp; omega
      | some size =>
        simp [p] at hp
        have a : size.val ≤ sender.val := by omega
        have c : size.val ≤ receiver.val := by omega
        have d : size.val ≤ limit.val := by omega
        simp [frame_admissibility, f, p, lift, a, c, d, fits, h1,h2,h3,h4,h5]
    · simp [frame_admissibility, f, ok]

theorem _root_.commonware_verification_simplex.impl_spec.guarantees.timing_admissibility.holds : claim% timing_admissibility := by
  intro config engine
  unfold timing_admissibility
  have canonical : ∀ x y, Timing.installed_as x y = .ok (decide
      (x.leader = y.leader ∧ x.certify = y.certify ∧ x.retry = y.retry ∧
       x.skip = y.skip ∧ x.retention = y.retention)) := by
    intro x y
    simp [Timing.installed_as]; split_ifs <;> simp_all
  have total : ∃ b, config.validated = .ok b := by
    unfold Timing.validated
    split_ifs <;> exact ⟨_, rfl⟩
  obtain ⟨v, h⟩ := total
  by_cases same : config = engine
  · subst engine; cases v <;> simp [h, canonical]
  · have diff : ¬(config.leader = engine.leader ∧ config.certify = engine.certify ∧
        config.retry = engine.retry ∧ config.skip = engine.skip ∧ config.retention = engine.retention) := by
      rintro ⟨h1,h2,h3,h4,h5⟩
      apply same
      cases config; cases engine; congr
    cases v <;> simp [h, canonical, diff]

theorem _root_.commonware_verification_simplex.impl_spec.guarantees.retention_covers_lag.holds : claim% retention_covers_lag := by
  intro current asked window
  by_cases future : asked > current
  · simp [retention_covers_lag, future]
  · obtain ⟨lag, hl, vl, _⟩ := result_of (U64.sub_spec (x := current) (y := asked) (by scalar_tac))
    simp [retention_covers_lag, future, hl, lift, bind_ok]
    rw [sat_sub]
    omega

end CommonwareSimplex.InterfaceProof
