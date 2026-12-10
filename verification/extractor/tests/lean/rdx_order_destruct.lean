
/-! ## The order of the destructors of associated types

Each instance below declares the destructor of an associated type whose value reaches a Drop
impl of this crate written after it in the source. Each one exists and elaborates after the
instance of that Drop impl. -/

#check @rdx_order_destruct.«rdx_order_destruct::{impl#0}».destruct_Item
#check @rdx_order_destruct.«rdx_order_destruct::{impl#1}».destruct_Output
#check @rdx_order_destruct.«rdx_order_destruct::{impl#2}».destruct_Target
#check @rdx_order_destruct.«rdx_order_destruct::{impl#3}».destruct_Item
#check @rdx_order_destruct.«rdx_order_destruct::{impl#3}».destruct_IntoIter
#check @rdx_order_destruct.«rdx_order_destruct::{impl#5}».destruct_Target

/-! ## The log of the Rust program

Each destructor adds its own power of ten to one atomic counter. -/

/-- The world a program ends in, and whether a panic ended it. -/
def logRun {α : Type} : Commonware.Prog α → World → Option (Bool × World)
  | .ret _, w => some (false, w)
  | .panic, w => some (true, w)
  | .op e k, w =>
    match w.exec e with
    | .next r w' => logRun (k r) w'
    | _ => none
  | .mark _ p, w => logRun p w
  | _, _ => none

/-- Whether a panic ended body, and the log it leaves. -/
def logOf (body : core.sync.atomic.Atomic Usize → M Unit) : Option (Bool × Nat) :=
  match (core.sync.atomic.Atomic_Usize.new (0 : Usize)).run 40 (World.init []) with
  | .ok c w0 =>
    match logRun ((body c).tree 200) w0 with
    | some (p, w1) =>
      match (core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed).run 10 w1 with
      | .ok v _ => some (p, v.val.toNat)
      | _ => none
    | none => none
  | _ => none

-- Rust: DA, DB, EC, DC, D2 and the holder drop, the bag yields no D1: 1111110.
example : logOf (fun c => rdx_order_destruct.f c) = some (false, 1111110) := by rfl
