// rustc gives &[u8] no drop glue. Lean writes it as Array U8, whose destructor Lean's search
// would find, so the drop that the model of map_or runs is bound to Destruct.none.
pub fn f<'a>(o: Option<u8>, d: &'a [u8]) -> &'a [u8] {
    o.map_or(d, |_| d)
}
