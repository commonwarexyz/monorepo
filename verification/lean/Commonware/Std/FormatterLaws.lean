import Commonware.Std.Formatter
import Commonware.Std.HashTable
import Commonware.Std.RawDrops
import Commonware.Core.UnwindLaws

/-!
# Laws of the formatter model

A formatter over a `String` appends every write and never fails. `fmt::write` hands each
argument a formatter of default options, on which the arguments of `str`, `String` (`ofStr`)
and the unsigned integers (`ofText`) write their text once (`WritesText`). So `format!` of such
arguments is the text of its template (`format_ofTexts`). A formatter over a writer that
refuses every write stops at the first write with its `Err`.
-/

namespace core.fmt.Formatter

@[simp] theorem stringOut_ofString (s : String) : (ofString s).stringOut = s := by
  simp [stringOut, ofString, ofWriter]

/-- Over a `String`, a write appends and returns `Ok`. -/
@[simp] theorem write_str_ofString (s data : String) :
    write_str (ofString s) data = pure (.Ok (), ofString (s ++ data)) := by
  simp [write_str, ofString, ofWriter, core.fmt.Write.write_str]

/-- A formatter over a `String` has default options. -/
@[simp] theorem alt_ofString (s : String) : (ofString s).alt = false := rfl

/-- The formatter over one `String` with the writer state of another is the one over that. -/
@[simp] theorem with_state_ofString (s t : String) :
    { ofString s with state := (ofString t).state } = ofString t := rfl

/-- The same, as `simp` writes the formatter. -/
@[simp] theorem mk_ofString (s t : String) :
    core.fmt.Formatter.mk (ofString t).state (ofString s).write false = ofString t := rfl

/-- A formatter over a `String` has default options already. -/
@[simp] theorem withDefaults_ofString (s : String) : (ofString s).withDefaults = ofString s := rfl

end core.fmt.Formatter

namespace Commonware.Std.Fmt

/-- How an argument writes its text: `str` with one `write_str` under any options, as
`Display` of `str` and `String` does (`Formatter::pad` with no width or precision), `int` by
`pad_integral`, as `Display` and `Debug` of the unsigned integers do, which under `#` writes
the empty prefix first. -/
inductive TextKind where
  | str
  | int

/-- The argument that writes the text `t` as the kind `k` does. -/
def ofKind : TextKind → String → core.fmt.rt.Argument
  | .str, t => ⟨fun f => f.write_str t⟩
  | .int, t => ⟨fun f => padIntegral f t⟩

/-- The argument of an unsigned integer whose decimal digits are `t`. -/
abbrev ofText (t : String) : core.fmt.rt.Argument := ofKind .int t

/-- The argument of a `str` or `String` `t`. -/
abbrev ofStr (t : String) : core.fmt.rt.Argument := ofKind .str t

/-- An argument whose `fmt` writes `t` once on a formatter of default options. -/
def WritesText (a : core.fmt.rt.Argument) (t : String) : Prop :=
  ∀ f : core.fmt.Formatter, a.fmt f.withDefaults = f.withDefaults.write_str t

theorem writesText_ofKind (k : TextKind) (t : String) : WritesText (ofKind k t) t := by
  intro f
  cases k <;> rfl

/-- Over a `String`, an argument of a text appends it and returns `Ok`. -/
@[simp] theorem ofKind_fmt_ofString (k : TextKind) (t s : String) :
    (ofKind k t).fmt (core.fmt.Formatter.ofString s)
      = pure (.Ok (), core.fmt.Formatter.ofString (s ++ t)) := by
  cases k <;> simp [ofKind, padIntegral]

/-- Arguments paired with the texts they write on a formatter of default options. -/
def AllWrite : List core.fmt.rt.Argument → List String → Prop
  | [], [] => True
  | a :: as, t :: ts => WritesText a t ∧ AllWrite as ts
  | _, _ => False

theorem allWrite_map (k : TextKind) : ∀ texts : List String, AllWrite (texts.map (ofKind k)) texts
  | [] => trivial
  | t :: ts => ⟨writesText_ofKind k t, allWrite_map k ts⟩

theorem new_display_u8 (x : U8) :
    core.fmt.rt.Argument.new_display x = pure (ofText (Display.text x)) := rfl
theorem new_display_u16 (x : U16) :
    core.fmt.rt.Argument.new_display x = pure (ofText (Display.text x)) := rfl
theorem new_display_u32 (x : U32) :
    core.fmt.rt.Argument.new_display x = pure (ofText (Display.text x)) := rfl
theorem new_display_u64 (x : U64) :
    core.fmt.rt.Argument.new_display x = pure (ofText (Display.text x)) := rfl
theorem new_display_usize (x : Usize) :
    core.fmt.rt.Argument.new_display x = pure (ofText (Display.text x)) := rfl
theorem new_display_str (s : String) :
    core.fmt.rt.Argument.new_display s = pure (ofStr s) := rfl

/-- `Debug` of a `u64` writes the text of its `Display` once. -/
theorem new_debug_u64 (x : U64) :
    core.fmt.rt.Argument.new_debug x = pure (ofText (Display.text x)) := rfl

/-- The text that `Debug` of an `Option<u64>` writes under default options. -/
def debugOptText : Option U64 → String
  | none => "None"
  | some v => "Some" ++ ("(" ++ (Display.text v ++ ")"))

/-- A `dyn Debug` whose `fmt` on a formatter over a `String` appends `t` and returns `Ok`. -/
def Appends (v : core.fmt.Debug.Dyn) (t : String) : Prop :=
  ∀ s, v.fmt (core.fmt.Formatter.ofString s) =
    pure (.Ok (), core.fmt.Formatter.ofString (s ++ t))

/-- Over a `String`, `debug_struct_field1_finish` of a name that is not empty and has no space
(the tuple form) and a value that appends `t` appends `name(t)` and returns `Ok`. -/
theorem debug_tuple1_ofString (s name t : String) (v : core.fmt.Debug.Dyn)
    (hsp : hasSpace name = false) (hne : name.isEmpty = false) (hv : Appends v t) :
    core.fmt.Formatter.debug_struct_field1_finish (core.fmt.Formatter.ofString s) name v =
      pure (.Ok (), core.fmt.Formatter.ofString (s ++ (name ++ ("(" ++ (t ++ ")"))))) := by
  simp [core.fmt.Formatter.debug_struct_field1_finish,
    core.fmt.Formatter.debug_struct_fields_finish, hsp, tupleNew, tupleField, tupleFinish,
    thenOk, callFmt, hv _, hne, String.append_assoc]

/-- `Debug` of an `Option<u64>` on a formatter over a `String` appends `None` or `Some(`, the
decimal digits and `)`, and returns `Ok`, with no other effect. -/
theorem debug_opt_u64_ofString (x : Option U64) (s : String) :
    core.fmt.Debug.fmt x (core.fmt.Formatter.ofString s) =
      pure (.Ok (), core.fmt.Formatter.ofString (s ++ debugOptText x)) := by
  cases x with
  | none => simp [core.fmt.Debug.fmt, debugOptText]
  | some v =>
    have hv : Appends (core.fmt.Debug.Dyn.ofRef v) (Display.text v) := fun s => by
      simp [core.fmt.Debug.Dyn.ofRef, core.fmt.Debug.fmt, core.fmt.Display.fmt, padIntegral]
    show core.fmt.Formatter.debug_struct_field1_finish _ "Some" _ = _
    rw [debug_tuple1_ofString s "Some" _ _ (by decide) (by decide) hv]
    rfl

/-- The steps of a template name only arguments it has. -/
theorem stepsGo_arg_lt (fuel : Nat) : ∀ (t : List U8) (n next : Nat) (ss : List Step),
    stepsGo fuel t n next = some ss → ∀ i, Step.arg i ∈ ss → i < n := by
  induction fuel with
  | zero => intro t n next ss h; simp [stepsGo] at h
  | succ fuel ih =>
    intro t n next ss h i hi
    cases t with
    | nil => simp [stepsGo] at h
    | cons b rest =>
      simp only [stepsGo] at h
      split at h
      · cases h; simp at hi
      split at h
      · cases hr : stepsGo fuel (rest.drop b.toNat) n next with
        | none => rw [hr] at h; cases h
        | some ss' =>
          rw [hr] at h; cases h
          simp only [List.mem_cons, reduceCtorEq, false_or] at hi
          exact ih _ _ _ _ hr i hi
      split at h
      · split at h
        · rename_i lo hi' rest'
          cases hr : stepsGo fuel (rest'.drop (lo.toNat + 256 * hi'.toNat)) n next with
          | none => rw [hr] at h; cases h
          | some ss' =>
            rw [hr] at h; cases h
            simp only [List.mem_cons, reduceCtorEq, false_or] at hi
            exact ih _ _ _ _ hr i hi
        · cases h
      split at h
      · split at h
        · rename_i hlt
          cases hr : stepsGo fuel rest n (next + 1) with
          | none => rw [hr] at h; cases h
          | some ss' =>
            rw [hr] at h; cases h
            simp only [List.mem_cons, Step.arg.injEq] at hi
            rcases hi with hi | hi
            · omega
            · exact ih _ _ _ _ hr i hi
        · cases h
      · cases h

/-- Writes of strings through a formatter, each once and in order, up to the first `Err`. -/
def writeAll : List String → core.fmt.Formatter →
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter)
  | [], f => pure (.Ok (), f)
  | x :: rest, f => do
    let (r, f) ← f.write_str x
    match r with
    | .Ok () => writeAll rest f
    | .Err e => pure (.Err e, f)

/-- Over a `String`, the writes append the strings in order and return `Ok`. -/
theorem writeAll_ofString (segs : List String) (s : String) :
    writeAll segs (core.fmt.Formatter.ofString s)
      = pure (.Ok (), core.fmt.Formatter.ofString (s ++ concatAll segs)) := by
  induction segs generalizing s with
  | nil => simp [writeAll, concatAll]
  | cons x rest ih =>
    simp only [writeAll, core.fmt.Formatter.write_str_ofString, pure_bind, ih, concatAll,
      String.append_assoc]

/-- The argument at index `i` of arguments that write `texts` writes the text at `i`. -/
theorem allWrite_get : ∀ (as : List core.fmt.rt.Argument) (texts : List String) (i : Nat),
    AllWrite as texts → i < texts.length →
      ∃ a, as.toArray[i]? = some a ∧ WritesText a (texts.getD i "")
  | a :: _, _ :: _, 0, h, _ => ⟨a, by simp, by simp only [AllWrite] at h; simpa using h.1⟩
  | _ :: as, _ :: ts, i + 1, h, hi => by
    simp only [AllWrite] at h
    obtain ⟨b, hb, hw⟩ := allWrite_get as ts i h.2 (by simpa using hi)
    exact ⟨b, by simpa using hb, by simpa using hw⟩
  | [], [], _, _, hi => absurd hi (by simp)
  | [], _ :: _, _, h, _ => by simp [AllWrite] at h
  | _ :: _, [], _, h, _ => by simp [AllWrite] at h

/-- The steps of a template whose arguments write texts are, on any formatter, the writes of
the step texts: `fmt::write` hands each argument a formatter of default options and keeps the
writer's state it leaves. -/
theorem runSteps_writes (as : List core.fmt.rt.Argument) (texts : List String)
    (ha : AllWrite as texts) (ss : List Step) (f : core.fmt.Formatter)
    (hs : ∀ i, Step.arg i ∈ ss → i < texts.length) :
    runSteps as.toArray ss f = writeAll (ss.map (stepText texts)) f := by
  induction ss generalizing f with
  | nil => rfl
  | cons st rest ih =>
    have hr : ∀ i, Step.arg i ∈ rest → i < texts.length := fun i h => hs i (by simp [h])
    cases st with
    | lit t =>
      simp only [runSteps, List.map_cons, stepText, writeAll]
      congr 1; funext p; obtain ⟨r, g⟩ := p; cases r <;> simp [ih _ hr]
    | arg i =>
      obtain ⟨a, hai, hw⟩ := allWrite_get as texts i ha (hs i (by simp))
      simp only [runSteps, hai, hw f, List.map_cons, stepText, writeAll,
        core.fmt.Formatter.write_str, bind_assoc, pure_bind]
      congr 1; funext p; obtain ⟨r, s⟩ := p; cases r <;> simp [ih _ hr]

/-- The steps of a template with the arguments of texts of one kind are the writes of the step
texts. -/
theorem runSteps_kind (k : TextKind) (texts : List String) (ss : List Step)
    (f : core.fmt.Formatter) (hs : ∀ i, Step.arg i ∈ ss → i < texts.length) :
    runSteps (texts.map (ofKind k)).toArray ss f = writeAll (ss.map (stepText texts)) f :=
  runSteps_writes _ texts (allWrite_map k texts) ss f hs

/-- The steps of a template with integer text arguments are the writes of the step texts. -/
theorem runSteps_texts (texts : List String) (ss : List Step) (f : core.fmt.Formatter)
    (hs : ∀ i, Step.arg i ∈ ss → i < texts.length) :
    runSteps (texts.map ofText).toArray ss f = writeAll (ss.map (stepText texts)) f :=
  runSteps_kind .int texts ss f hs

theorem runSteps_text1 (a : String) (ss : List Step) (f : core.fmt.Formatter)
    (hs : ∀ i, Step.arg i ∈ ss → i < 1) :
    runSteps #[ofText a] ss f = writeAll (ss.map (stepText [a])) f :=
  runSteps_texts [a] ss f hs

theorem runSteps_text2 (a b : String) (ss : List Step) (f : core.fmt.Formatter)
    (hs : ∀ i, Step.arg i ∈ ss → i < 2) :
    runSteps #[ofText a, ofText b] ss f = writeAll (ss.map (stepText [a, b])) f :=
  runSteps_texts [a, b] ss f hs

/-- Over a `String`, the steps of a template with text arguments of one kind append the step
texts. -/
theorem runSteps_ofKinds (k : TextKind) (texts : List String) (ss : List Step) (s : String)
    (hs : ∀ i, Step.arg i ∈ ss → i < texts.length) :
    runSteps (texts.map (ofKind k)).toArray ss (core.fmt.Formatter.ofString s)
      = pure (.Ok (), core.fmt.Formatter.ofString (s ++ concatAll (ss.map (stepText texts)))) := by
  rw [runSteps_kind k texts ss _ hs, writeAll_ofString]

/-- Over a `String`, the steps of a template with integer text arguments append the step
texts. -/
theorem runSteps_ofTexts (texts : List String) (ss : List Step) (s : String)
    (hs : ∀ i, Step.arg i ∈ ss → i < texts.length) :
    runSteps (texts.map ofText).toArray ss (core.fmt.Formatter.ofString s)
      = pure (.Ok (), core.fmt.Formatter.ofString (s ++ concatAll (ss.map (stepText texts)))) :=
  runSteps_ofKinds .int texts ss s hs

/-- `format!` of a template with default placeholders and text arguments of one kind is the
text of the template (Std/Format.lean `render`). -/
theorem format_ofKinds (k : TextKind) (t : Array U8) (texts : List String)
    (h : (steps t.toList texts.length).isSome) :
    alloc.fmt.format ⟨t, (texts.map (ofKind k)).toArray⟩ = pure (render t.toList texts) := by
  obtain ⟨ss, hss⟩ := Option.isSome_iff_exists.mp h
  have hlen : (texts.map (ofKind k)).toArray.size = texts.length := by simp
  have hlt := stepsGo_arg_lt _ _ _ _ _ hss
  unfold alloc.fmt.format fmtWrite
  simp only [hlen, hss, runSteps_ofKinds k texts ss "" hlt, pure_bind,
    core.fmt.Formatter.stringOut_ofString, String.empty_append, render_eq_steps]

/-- `format!` of a template with default placeholders and integer text arguments is the text
of the template. -/
theorem format_ofTexts (t : Array U8) (texts : List String)
    (h : (steps t.toList texts.length).isSome) :
    alloc.fmt.format ⟨t, (texts.map ofText).toArray⟩ = pure (render t.toList texts) :=
  format_ofKinds .int t texts h

/-- `format!` with one, two or three integer text arguments, as generated code builds them,
when the template decodes: its text. A proof discharges the premise by `decide` on the
template. -/
theorem format_text1_of (t : Array U8) (a : String) (h : (steps t.toList 1).isSome = true) :
    alloc.fmt.format ⟨t, #[ofText a]⟩ = pure (render t.toList [a]) :=
  format_ofTexts t [a] h

theorem format_text2_of (t : Array U8) (a b : String) (h : (steps t.toList 2).isSome = true) :
    alloc.fmt.format ⟨t, #[ofText a, ofText b]⟩ = pure (render t.toList [a, b]) :=
  format_ofTexts t [a, b] h

theorem format_text3_of (t : Array U8) (a b c : String)
    (h : (steps t.toList 3).isSome = true) :
    alloc.fmt.format ⟨t, #[ofText a, ofText b, ofText c]⟩ = pure (render t.toList [a, b, c]) :=
  format_ofTexts t [a, b, c] h

/-- Over a writer that refuses every write, the writes of a nonempty list stop at the first
with its `Err` and leave the formatter as it was. -/
theorem writeAll_refused (segs : List String) (h : segs ≠ []) (f : core.fmt.Formatter)
    (hf : ∀ v data, f.write v data = pure (.Err ⟨⟩, v)) :
    writeAll segs f = pure (.Err ⟨⟩, f) := by
  cases segs with
  | nil => exact absurd rfl h
  | cons x rest => simp [writeAll, core.fmt.Formatter.write_str, hf]

/-- A single write is a write of a one-string list. -/
theorem writeAll_single (f : core.fmt.Formatter) (d : String) :
    writeAll [d] f = core.fmt.Formatter.write_str f d := by
  simp only [writeAll, bind_assoc]
  conv => rhs; rw [← bind_pure (core.fmt.Formatter.write_str f d)]
  congr 1
  funext p
  obtain ⟨r, s⟩ := p
  cases r <;> rfl

end Commonware.Std.Fmt

/-! ## The footprint of a panic message

A panic message that formats a value runs that value's `Debug::fmt` in std's panic hook
(`Std.Fmt.inHook`). Then the panic unwinds and drops the value. These are the only effects before
the panic. -/

namespace Commonware.Std.Fmt

theorem hookTree_within {α : Type} {A : Eff → Prop} {p : Prog α} (h : p.Within A) :
    (hookTree p).Within A := by
  induction h with
  | ret a => exact .ret a
  | panic => exact .abort
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k he _ ih => exact .op e _ he ih
  | mark m p hm _ ih =>
    cases m with
    | unwind => exact .abort
    | push c => exact .mark _ _ hm ih
    | pop => exact .mark _ _ hm ih
    | here => exact .mark _ _ hm ih

theorem hookTree_noMarks {α : Type} {p : Prog α} (h : p.NoMarks) : (hookTree p).NoMarks := by
  induction h with
  | ret a => exact .ret a
  | panic => exact .abort
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k _ ih => exact .op e _ ih
  | unwind p _ _ _ => exact .abort

/-- What the panic hook runs has the footprint of what it runs. -/
theorem within_inHook {α : Type} {A : Eff → Prop} {m : M α} (h : m.Within A) :
    (inHook m).Within A :=
  fun n => hookTree_within (h n)

/-- `unwrap_failed` performs the effects of the value's `Debug::fmt` on the formatter of the
message, then those of its drop. -/
theorem within_unwrapFailed {α E : Type} [core.fmt.Debug E] [core.marker.Destruct E]
    {A : Eff → Prop} (msg : String) (e : E)
    (h : (core.fmt.Debug.fmt e (core.fmt.Formatter.ofString (msg ++ ": "))).Within A)
    (hd : (core.mem.drop_glue e).Within A) : (unwrapFailed msg e : M α).Within A :=
  M.Within.bind (within_inHook h) fun _ =>
    M.within_unwinding (by simpa using hd) M.within_panic

end Commonware.Std.Fmt

/-! ## The error types of core and hashbrown in a panic message

Over a `String` their `Debug` appends a fixed text and returns `Ok`, and their drop runs no
code. So `unwrap` or `expect` of one is a panic with no other effect.

```text
 error                                 Debug text
 TryFromIntError(IntErrorKind::k)      TryFromIntError(k)
 TryFromSliceError(())                 TryFromSliceError(())
 hashbrown AbsentEntry                 AbsentEntry
```
-/

namespace Commonware.Std.Fmt

theorem debug_tryFromIntError_ofString (e : core.num.error.TryFromIntError) (s : String) :
    core.fmt.Debug.fmt e (core.fmt.Formatter.ofString s) =
      pure (.Ok (), core.fmt.Formatter.ofString
        (s ++ ("TryFromIntError" ++ ("(" ++ (kindName e.kind ++ ")"))))) := by
  have hv : Appends (core.fmt.Debug.Dyn.ofRef e.kind) (kindName e.kind) := fun s => by
    simp [core.fmt.Debug.Dyn.ofRef, core.fmt.Debug.fmt]
  show core.fmt.Formatter.debug_struct_field1_finish _ "TryFromIntError" _ = _
  exact debug_tuple1_ofString s "TryFromIntError" _ _ (by decide) (by decide) hv

theorem debug_tryFromSliceError_ofString (e : core.array.TryFromSliceError) (s : String) :
    core.fmt.Debug.fmt e (core.fmt.Formatter.ofString s) =
      pure (.Ok (), core.fmt.Formatter.ofString
        (s ++ ("TryFromSliceError" ++ ("(" ++ ("()" ++ ")"))))) := by
  have hv : Appends (core.fmt.Debug.Dyn.ofRef ()) "()" := fun s => by
    simp [core.fmt.Debug.Dyn.ofRef, core.fmt.Debug.fmt]
  show core.fmt.Formatter.debug_struct_field1_finish _ "TryFromSliceError" _ = _
  exact debug_tuple1_ofString s "TryFromSliceError" _ _ (by decide) (by decide) hv

theorem debug_absentEntry_ofString {T A : Type} (e : hashbrown.table.AbsentEntry T A)
    (s : String) :
    core.fmt.Debug.fmt e (core.fmt.Formatter.ofString s) =
      pure (.Ok (), core.fmt.Formatter.ofString (s ++ "AbsentEntry")) :=
  core.fmt.Formatter.write_str_ofString s "AbsentEntry"

@[simp] theorem unwrapFailed_tryFromIntError {α : Type} (msg : String)
    (e : core.num.error.TryFromIntError) : (unwrapFailed msg e : M α) = M.panic :=
  unwrapFailed_of_pure msg e (debug_tryFromIntError_ofString e _) rfl

@[simp] theorem unwrapFailed_tryFromSliceError {α : Type} (msg : String)
    (e : core.array.TryFromSliceError) : (unwrapFailed msg e : M α) = M.panic :=
  unwrapFailed_of_pure msg e (debug_tryFromSliceError_ofString e _) rfl

@[simp] theorem unwrapFailed_absentEntry {α T A : Type} (msg : String)
    (e : hashbrown.table.AbsentEntry T A) : (unwrapFailed msg e : M α) = M.panic :=
  unwrapFailed_of_pure msg e (debug_absentEntry_ofString e _) rfl

end Commonware.Std.Fmt

/-- The `Debug` of a layout error on a formatter over a `String`: the name appended, `Ok`. -/
theorem Commonware.Raw.LayoutError.debug_eq (e : Commonware.Raw.LayoutError) (s : String) :
    core.fmt.Debug.fmt e (core.fmt.Formatter.ofString s) =
      pure (.Ok (), { core.fmt.Formatter.ofString s with
        state := Commonware.Cell.enc (s ++ "LayoutError") }) := by
  show core.fmt.Formatter.write_str _ "LayoutError" = _
  simp only [core.fmt.Formatter.write_str, core.fmt.Formatter.ofString,
    core.fmt.Formatter.ofWriter, Commonware.Cell.dec_enc]
  all_goals rfl

/-- The panic of `unwrap_failed` for a layout error has no other effect: its `Debug` writes to
the `String` of the panic message, which never fails, and its drop runs no code. -/
@[simp] theorem Commonware.Raw.LayoutError.unwrapFailed_eq {α : Type}
    (e : Commonware.Raw.LayoutError) (msg : String) :
    (Commonware.Std.Fmt.unwrapFailed msg e : M α) = M.panic :=
  Commonware.Std.Fmt.unwrapFailed_of_pure msg e (Commonware.Raw.LayoutError.debug_eq e _)
    (Commonware.Raw.LayoutError.drop_glue_eq e)

/-- `Result::expect` of a layout error is a panic with no other effect. -/
theorem Commonware.Raw.LayoutError.expect_err {T : Type} (e : Commonware.Raw.LayoutError)
    (msg : String) : core.result.Result.expect (T := T) (.Err e) msg = M.panic :=
  Commonware.Raw.LayoutError.unwrapFailed_eq e msg
