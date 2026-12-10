<!-- Provenance: extractor 0.0.1, rustc 1.102.0-nightly (3ef0c22cd 2026-11-11), targets.toml sip128 5dc9a3a32ca32597a1d59f6e3bb9ab2b -->
## commonware_codec

### codec/src/buf.rs

extracted 7, opaque 0, erased 0, not selected 9, blocked 4

| line | function | status | detail |
| --- | --- | --- | --- |
| 37 | Buf::take_owned | extracted |  |
| 46 | Buf::try_take_owned | extracted |  |
| 70 | OwnedBytes::claim | blocked | impl self type (dyn std::any::Any + 'static) has no Lean name |
| 81 | OwnedBytes::from_bytes | extracted |  |
| 90 | Buf::take_owned | blocked | codec/src/buf.rs:91:9: 91:17: a mutable reference stored inside a value is dereferenced |
| 98 | Buf::take_owned | not selected |  |
| 114 | Buf::take_owned | not selected |  |
| 200 | Debug::fmt | not selected |  |
| 208 | Buf::remaining | extracted |  |
| 213 | Buf::chunk | extracted |  |
| 218 | Buf::advance | extracted |  |
| 223 | Buf::copy_to_slice | extracted |  |
| 249 | Debug::fmt | blocked | codec/src/buf.rs:252:5: 252:21: std::fmt::Debug of bytes::Bytes: rustc chose bytes::fmt::debug::<impl std::fmt::Debug for bytes::Bytes>, which no hand model has an instance of: a declared instance would leave its fmt uninterpreted, where Rust runs it (a panic message, unwrap, expect, format!) (exact.rs fmt_model) |
| 260 | Viewing::new | not selected |  |
| 287 | Viewing::split_to | not selected |  |
| 303 | Buf::remaining | not selected |  |
| 308 | Buf::chunk | not selected |  |
| 313 | Buf::advance | not selected |  |
| 322 | Buf::copy_to_slice | not selected |  |
| 327 | Buf::copy_to_bytes | blocked | codec/src/buf.rs:329:9: 329:41: no row for Bytes method slice_ref |

### codec/src/codec.rs

extracted 12, opaque 0, erased 0, not selected 0, blocked 9

| line | function | status | detail |
| --- | --- | --- | --- |
| 58 | EncodeSize::encode_size_slice | extracted |  |
| 71 | EncodeSize::encode_inline_size | extracted |  |
| 90 | EncodeSize::encode_inline_size_slice | extracted |  |
| 104 | EncodeSize::encode_size | extracted |  |
| 109 | EncodeSize::encode_size_slice | extracted |  |
| 117 | EncodeSize::encode_inline_size_slice | extracted |  |
| 146 | Write::write_slice | extracted |  |
| 159 | Write::write_bufs | extracted |  |
| 175 | Write::write_slice_bufs | extracted |  |
| 187 | EncodeSize::encode_size | blocked | codec/src/codec.rs:187:5: 189:6: a destructor Rust runs that the model would skip: a shared owner alloc::rcs::arc::Arc over T, whose drop runs code, while the model of the owner does not count its copies |
| 192 | EncodeSize::encode_inline_size | blocked | codec/src/codec.rs:192:5: 194:6: a destructor Rust runs that the model would skip: a shared owner alloc::rcs::arc::Arc over T, whose drop runs code, while the model of the owner does not count its copies |
| 199 | Write::write | blocked | codec/src/codec.rs:199:5: 201:6: a destructor Rust runs that the model would skip: a shared owner alloc::rcs::arc::Arc over T, whose drop runs code, while the model of the owner does not count its copies |
| 204 | Write::write_bufs | blocked | codec/src/codec.rs:204:5: 206:6: a destructor Rust runs that the model would skip: a shared owner alloc::rcs::arc::Arc over T, whose drop runs code, while the model of the owner does not count its copies |
| 247 | Read::read_vec | extracted |  |
| 280 | Read::read_array | extracted |  |
| 291 | Read::read_cfg | blocked | codec/src/codec.rs:291:5: 293:6: a destructor Rust runs that the model would skip: a shared owner alloc::rcs::arc::Arc over T, whose drop runs code, while the model of the owner does not count its copies |
| 311 | Encode::encode | blocked | codec/src/codec.rs:328:9: 328:32: commonware_codec::codec::Write::write needs impl bytes::buf::buf_mut::BufMut for bytes::bytes_mut::BytesMut, which has no row |
| 325 | Encode::encode_mut | blocked | codec/src/codec.rs:328:9: 328:32: commonware_codec::codec::Write::write needs impl bytes::buf::buf_mut::BufMut for bytes::bytes_mut::BytesMut, which has no row |
| 356 | Decode::decode_cfg | blocked | codec/src/codec.rs:358:22: 358:51: drops from rustc: a panic that unwinds out of commonware_codec::codec::Read::read_cfg drops a value of type <impl Input as buf::Input>::Buf that the call borrows by &mut: Rust drops it as the callee left it, and the model has its value from before the call, and it is a method of a trait whose impl rustc does not resolve to a function of this crate that takes them as its lent, and whose class field takes no lent (LENT_METHODS) |
| 389 | EncodeFixed::encode_fixed | extracted |  |
| 418 | DecodeFixed::decode_fixed | blocked | codec/src/codec.rs:358:22: 358:51: drops from rustc: a panic that unwinds out of commonware_codec::codec::Read::read_cfg drops a value of type <impl Input as buf::Input>::Buf that the call borrows by &mut: Rust drops it as the callee left it, and the model has its value from before the call, and it is a method of a trait whose impl rustc does not resolve to a function of this crate that takes them as its lent, and whose class field takes no lent (LENT_METHODS) |

### codec/src/config.rs

extracted 3, opaque 0, erased 0, not selected 11, blocked 0

| line | function | status | detail |
| --- | --- | --- | --- |
| 34 | Hash::hash | not selected |  |
| 44 | From_core_ops_range_Range::from | not selected |  |
| 50 | From_core_ops_range_RangeInclusive::from | extracted |  |
| 56 | From_core_ops_range_RangeFrom::from | not selected |  |
| 62 | From_core_ops_range_RangeTo::from | not selected |  |
| 68 | From_core_ops_range_RangeToInclusive::from | not selected |  |
| 74 | From_core_ops_range_RangeFull::from | not selected |  |
| 82 | From_commonware_codec_config_RangeCfg_NonZero_U32::from | not selected |  |
| 116 | RangeCfg::new | extracted |  |
| 124 | RangeCfg::exact | not selected |  |
| 132 | RangeCfg::contains | extracted |  |
| 152 | RangeCfg::map | not selected |  |
| 161 | RangeBounds_T::start_bound | not selected |  |
| 165 | RangeBounds_T::end_bound | not selected |  |

### codec/src/error.rs

extracted 1, opaque 0, erased 0, not selected 0, blocked 0

| line | function | status | detail |
| --- | --- | --- | --- |
| 8 | Debug::fmt | extracted |  |

### codec/src/extensions.rs

extracted 1, opaque 0, erased 0, not selected 1, blocked 2

| line | function | status | detail |
| --- | --- | --- | --- |
| 16 | ReadExt::read | extracted |  |
| 59 | DecodeExt::decode | blocked | codec/src/codec.rs:358:22: 358:51: drops from rustc: a panic that unwinds out of commonware_codec::codec::Read::read_cfg drops a value of type <impl Input as buf::Input>::Buf that the call borrows by &mut: Rust drops it as the callee left it, and the model has its value from before the call, and it is a method of a trait whose impl rustc does not resolve to a function of this crate that takes them as its lent, and whose class field takes no lent (LENT_METHODS) |
| 75 | ReadRangeExt::read_range | not selected |  |
| 93 | DecodeRangeExt::decode_range | blocked | codec/src/codec.rs:358:22: 358:51: drops from rustc: a panic that unwinds out of commonware_codec::codec::Read::read_cfg drops a value of type <impl Input as buf::Input>::Buf that the call borrows by &mut: Rust drops it as the callee left it, and the model has its value from before the call, and it is a method of a trait whose impl rustc does not resolve to a function of this crate that takes them as its lent, and whose class field takes no lent (LENT_METHODS) |

### codec/src/types/bytes.rs

extracted 1, opaque 0, erased 0, not selected 4, blocked 0

| line | function | status | detail |
| --- | --- | --- | --- |
| 11 | Write::write | not selected |  |
| 17 | Write::write_bufs | not selected |  |
| 25 | EncodeSize::encode_size | not selected |  |
| 30 | EncodeSize::encode_inline_size | not selected |  |
| 39 | Read::read_cfg | extracted |  |

### codec/src/types/primitives.rs

extracted 3, opaque 0, erased 0, not selected 18, blocked 5

| line | function | status | detail |
| --- | --- | --- | --- |
| 38 | Write::write | not selected |  |
| 46 | Read::read_cfg | not selected |  |
| 53 | Read::read_vec | blocked | codec/src/types/primitives.rs:57:21: 57:52: no destructor has a name for i128, which Lean writes as I128 |
| 63 | Read::read_array | blocked | codec/src/types/primitives.rs:65:20: 65:64: no destructor has a name for i128, which Lean writes as I128 |
| 89 | Write::write | not selected |  |
| 94 | Write::write_slice | not selected |  |
| 99 | Write::write_slice_bufs | not selected |  |
| 108 | Read::read_cfg | not selected |  |
| 114 | Read::read_vec | blocked | codec/src/types/primitives.rs:117:9: 117:34: a value that wraps mutable references is used up by a call, which could keep the references: only a model that gives the value back as it is at its drop may take it (raw_bytes.rs uses_up_wrapped) |
| 122 | Read::read_array | not selected |  |
| 138 | Write::write | not selected |  |
| 146 | Read::read_cfg | not selected |  |
| 152 | Read::read_vec | not selected |  |
| 170 | Write::write | extracted |  |
| 180 | Read::read_cfg | extracted |  |
| 192 | EncodeSize::encode_size | extracted |  |
| 202 | Write::write | not selected |  |
| 210 | Read::read_cfg | blocked | codec/src/types/primitives.rs:117:9: 117:34: a value that wraps mutable references is used up by a call, which could keep the references: only a model that gives the value back as it is at its drop may take it (raw_bytes.rs uses_up_wrapped) |
| 230 | Write::write | not selected |  |
| 235 | Write::write_bufs | not selected |  |
| 244 | Read::read_cfg | not selected |  |
| 256 | Write::write | not selected |  |
| 264 | Write::write_bufs | not selected |  |
| 274 | EncodeSize::encode_size | not selected |  |
| 279 | EncodeSize::encode_inline_size | not selected |  |
| 293 | Read::read_cfg | blocked | codec/src/types/primitives.rs:117:9: 117:34: a value that wraps mutable references is used up by a call, which could keep the references: only a model that gives the value back as it is at its drop may take it (raw_bytes.rs uses_up_wrapped) |

### codec/src/util.rs

extracted 2, opaque 0, erased 0, not selected 3, blocked 0

| line | function | status | detail |
| --- | --- | --- | --- |
| 11 | util::at_least | extracted |  |
| 22 | util::at_least_items | extracted |  |
| 34 | util::max_items_size | not selected |  |
| 45 | util::read_fixed_vec | not selected |  |
| 61 | util::ensure_zeros | not selected |  |

### codec/src/varint.rs

extracted 8, opaque 0, erased 0, not selected 16, blocked 6

| line | function | status | detail |
| --- | --- | --- | --- |
| 90 | Clone::clone | not selected |  |
| 97 | Default::default | not selected |  |
| 105 | Decoder::new | extracted |  |
| 119 | Decoder::feed | extracted |  |
| 194 | UPrim::from_u8 | not selected |  |
| 199 | UPrim::leading_zeros | not selected |  |
| 204 | UPrim::as_u8 | not selected |  |
| 220 | UPrim::from_u8 | not selected |  |
| 229 | UPrim::leading_zeros | not selected |  |
| 234 | UPrim::as_u8 | not selected |  |
| 261 | sealed::assert_equal_size | not selected |  |
| 275 | SPrim::as_zigzag | not selected |  |
| 285 | SPrim::un_zigzag | not selected |  |
| 304 | Hash::hash | not selected |  |
| 313 | From_commonware_codec_varint_UInt::from | not selected |  |
| 324 | From_commonware_codec_varint_UInt::from | not selected |  |
| 330 | Write::write | extracted |  |
| 337 | Read::read_cfg | extracted |  |
| 343 | EncodeSize::encode_size | extracted |  |
| 387 | Hash::hash | not selected |  |
| 396 | From_commonware_codec_varint_SInt::from | not selected |  |
| 406 | Write::write | blocked | local trait commonware_codec.varint.sealed.SPrim: class extraction is not implemented, list it under opaque |
| 413 | Read::read_cfg | blocked | local trait commonware_codec.varint.sealed.SPrim: class extraction is not implemented, list it under opaque |
| 419 | EncodeSize::encode_size | blocked | local trait commonware_codec.varint.sealed.SPrim: class extraction is not implemented, list it under opaque |
| 436 | varint::write | extracted |  |
| 482 | varint::read | extracted |  |
| 502 | varint::size | extracted |  |
| 508 | varint::write_signed | blocked | local trait commonware_codec.varint.sealed.SPrim: class extraction is not implemented, list it under opaque |
| 513 | varint::read_signed | blocked | local trait commonware_codec.varint.sealed.SPrim: class extraction is not implemented, list it under opaque |
| 518 | varint::size_signed | blocked | local trait commonware_codec.varint.sealed.SPrim: class extraction is not implemented, list it under opaque |
