-- Test model: the formatting instances of Std/Formatter.lean and Std/RawDrops.lean, under the
-- module name Commonware.Std.Formatter, so that a case whose generated Lean the library checks
-- imports the real module (exact.rs fmt_model reads these heads and names). This file is never
-- built.
instance core.fmt.instDisplayU8 : core.fmt.Display U8 where
instance core.fmt.instDisplayU16 : core.fmt.Display U16 where
instance core.fmt.instDisplayU32 : core.fmt.Display U32 where
instance core.fmt.instDisplayU64 : core.fmt.Display U64 where
instance core.fmt.instDisplayUsize : core.fmt.Display Usize where
instance core.fmt.instDisplayStr : core.fmt.Display String where
instance core.fmt.instDisplayString : core.fmt.Display alloc.string.String where
instance core.fmt.instDebugU64 : core.fmt.Debug U64 where
instance core.fmt.instDebugU8 : core.fmt.Debug U8 where
instance core.fmt.instDebugU16 : core.fmt.Debug U16 where
instance core.fmt.instDebugU32 : core.fmt.Debug U32 where
instance core.fmt.instDebugUsize : core.fmt.Debug Usize where
instance core.fmt.instDebugBool : core.fmt.Debug Bool where
instance core.fmt.instDebugUnit : core.fmt.Debug Unit where
instance core.fmt.instDebugDyn : core.fmt.Debug core.fmt.Debug.Dyn where
instance core.fmt.instDebugStr : core.fmt.Debug String where
instance core.fmt.instDebugString : core.fmt.Debug alloc.string.String where
instance core.fmt.instDebugArray {T : Type} [core.fmt.Debug T] : core.fmt.Debug (Array T) where
instance core.fmt.instDebugOption {T : Type} [core.fmt.Debug T] : core.fmt.Debug (Option T) where
instance core.fmt.instDebugIntErrorKind : core.fmt.Debug core.num.error.IntErrorKind where
instance core.fmt.instDebugTryFromIntError : core.fmt.Debug core.num.error.TryFromIntError where
instance core.fmt.instDebugTryFromSliceError : core.fmt.Debug core.array.TryFromSliceError where
instance core.fmt.instDisplayArguments : core.fmt.Display core.fmt.Arguments where
instance core.fmt.instDebugLayoutError : core.fmt.Debug Commonware.Raw.LayoutError where
