import Commonware.Std.CoreInst
import Commonware.Std.Alloc

/-!
# `const_hex`

`const_hex::encode` of the `const-hex` crate: "Encodes `data` as a hex string using
lowercase characters." Every byte gives two digits, the high nibble first. The crate picks a
SIMD or table routine per machine, so the model states the result, not the routine.
-/

namespace Commonware.Std

/-- The lowercase hex digit of a nibble. -/
def hexDigit (n : Nat) : Char :=
  if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)

/-- The lowercase hex text of a byte string. -/
def hexEncode (bytes : Array U8) : String :=
  String.ofList (bytes.toList.flatMap fun b => [hexDigit (b.toNat / 16), hexDigit (b.toNat % 16)])

example : hexEncode #[0x00, 0x9f, 0xde, 0xad] = "009fdead" := by decide

end Commonware.Std

/-- `const_hex::encode<T: AsRef<[u8]>>` (const-hex-1.19.1 lib.rs 264-266): the hex text of
`data.as_ref()`. It takes `data` by value, so `data` drops once the text is made, and while a
panic of `as_ref` unwinds. -/
def const_hex.encode {T : Type} [core.convert.AsRef T (Array U8)] [core.marker.Destruct T]
    (data : T) : M alloc.string.String := do
  let bytes ← M.unwinding [core.mem.drop_glue data]
    (core.convert.AsRef.as_ref (T := Array U8) data)
  let text := Commonware.Std.hexEncode bytes
  core.mem.drop_glue data
  pure text

theorem const_hex.encode_eq {T : Type} [core.convert.AsRef T (Array U8)]
    [core.marker.Destruct T] (data : T) :
    const_hex.encode data
      = (do let bytes ← M.unwinding [core.mem.drop_glue data]
              (core.convert.AsRef.as_ref (T := Array U8) data)
            core.mem.drop_glue data
            pure (Commonware.Std.hexEncode bytes)) := rfl

/-- On a borrowed byte slice, whose destructor generated code binds to
`core.marker.Destruct.none`, the result is its hex text. -/
theorem const_hex.encode_ref_eq (data : Array U8) :
    @const_hex.encode (Array U8) _ core.marker.Destruct.none data
      = pure (Commonware.Std.hexEncode data) := by
  simp only [const_hex.encode, core.convert.AsRef.as_ref_slice_eq]
  exact M.ext fun _ => rfl

/-- On a byte slice whose drop runs nothing the result is its hex text. -/
theorem const_hex.encode_slice_eq [core.marker.Destruct (Array U8)]
    [Commonware.Std.QuietDrop (Array U8)] (data : Array U8) :
    const_hex.encode data = pure (Commonware.Std.hexEncode data) := by
  simp [const_hex.encode, core.convert.AsRef.as_ref_slice_eq, Commonware.Std.QuietDrop.drop_eq,
    M.unwinding_cons_pure, M.unwinding_nil]
