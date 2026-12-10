#!/usr/bin/env bash
# Runs the driver on each file in tests/inputs and checks that it is rejected with the
# expected message, or accepted when no message is expected.
#
# Usage: verification/extractor/tests/run.sh
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
target="${CARGO_TARGET_DIR:-$here/../../../target/verification}"
(cd "$here/.." && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target/extractor" cargo build --quiet) || exit 1
driver="$target/extractor/debug/commonware-extractor"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# name | text the error must contain (empty: the input must extract) | text the output must
# contain | text it must not contain. Both texts are searched in Funs.lean, or in the generated
# file they name first, as in "Types.lean:".
tab=$'\t'
cases=(
    "pos_basic|"
    # rustc's effective visibility of the generated functions and fields (visibility.txt).
    "pos_visibility||visibility.txt:fn${tab}pos_visibility.Api.get${tab}exported"
    "pos_visibility||visibility.txt:fn${tab}pos_visibility.Api.helper${tab}internal"
    "pos_visibility||visibility.txt:fn${tab}pos_visibility.crate_only${tab}internal"
    "pos_visibility||visibility.txt:fn${tab}pos_visibility.f${tab}exported"
    "pos_visibility||visibility.txt:fn${tab}pos_visibility.inner.make${tab}internal"
    "pos_visibility||visibility.txt:field${tab}pos_visibility.Api.shown${tab}exported"
    "pos_visibility||visibility.txt:field${tab}pos_visibility.Api.hidden${tab}internal"
    "pos_visibility||visibility.txt:field${tab}pos_visibility.inner.Hidden.x${tab}internal"
    # The types and the classes of traits, which decide the instances a statement may use.
    "pos_visibility_items||visibility.txt:type${tab}pos_visibility_items.Shown${tab}exported"
    "pos_visibility_items||visibility.txt:type${tab}pos_visibility_items.Kept${tab}internal"
    "pos_visibility_items||visibility.txt:type${tab}pos_visibility_items.Choice${tab}exported"
    "pos_visibility_items||visibility.txt:trait${tab}pos_visibility_items.Open${tab}exported"
    "pos_visibility_items||visibility.txt:trait${tab}pos_visibility_items.Closed${tab}internal"
    "pos_visibility_items||visibility.txt:trait${tab}pos_visibility_items.Source.Out_U8${tab}exported"
    # A trait whose class no generated file declares has no line, though the coverage table runs
    # the method of its impl.
    "pos_visibility_unused_trait||visibility.txt:fn${tab}pos_visibility_unused_trait.f${tab}exported|visibility.txt:trait${tab}pos_visibility_unused_trait.Other"
    # The proof-side names and order of verification/fields.toml (fields.rs): a listed field has
    # its proof-side name in the structure, its projection, its update and visibility.txt, the
    # structure carries the tag fields_table and has the fields in the order of the section, a
    # constructor takes them in that order, and a method named like a field takes a prime. A
    # table that names a missing field or struct or a crate the run does not extract, gives a
    # field two entries, two fields one name or a field none, is refused.
    "pos_fields||Types.lean:  size : U8"
    "pos_fields||Types.lean:(verification/fields.toml). -/"
    "pos_fields||Types.lean:  cap : U8"
    "pos_fields||Types.lean:attribute [fields_table] pos_fields.Buf"
    "pos_fields||with size :="
    "pos_fields||visibility.txt:field${tab}pos_fields.Buf.size${tab}internal"
    "pos_fields|||Types.lean:  len : U8"
    "pos_fields_order||Types.lean:attribute [fields_table] pos_fields_order.S"
    "pos_fields_order||(pos_fields_order.S.mk t6 t4 t5)"
    "pos_fields_order||pos_fields_order.S.first'"
    "pos_fields_tuple||Types.lean:attribute [fields_table] pos_fields_tuple.T"
    "pos_fields_tuple||(pos_fields_tuple.T.mk t4 t3)"
    "pos_fields_tuple||(fun a0 a1 => pure (pos_fields_tuple.T.mk a1 a0))"
    "neg_fields_missing|has no field length"
    "neg_fields_twice|a second entry for the field len"
    "neg_fields_partial|the section of neg_fields_partial::Buf lists no entry for its field cap"
    "neg_fields_name|a second field of neg_fields_name::Buf with the proof-side name size"
    "neg_fields_struct|the crate neg_fields_struct has no struct neg_fields_struct::Buffer"
    "neg_fields_crate|names no crate that targets.toml extracts"
    "neg_fields_syntax|expected name = \"field\""
    "pos_visibility_paths||visibility.txt:fn${tab}pos_visibility_paths.inner.deep${tab}exported"
    "pos_visibility_paths||visibility.txt:fn${tab}pos_visibility_paths.inner.globbed${tab}exported"
    "pos_visibility_paths||visibility.txt:fn${tab}pos_visibility_paths.inner.crated${tab}internal"
    "pos_visibility_paths||visibility.txt:fn${tab}pos_visibility_paths.inner.Hidden.get${tab}exported"
    "pos_visibility_paths||visibility.txt:field${tab}pos_visibility_paths.inner.Hidden.x${tab}exported"
    "pos_visibility_paths||visibility.txt:fn${tab}pos_visibility_paths.inner.Opaque.Get.get${tab}internal"
    "neg_borrow_join|conflicting mutable borrow"
    "neg_borrow_stored|a mutable reference is used as a value"
    "neg_borrow_returned|holds a mutable reference that borrows no argument"
    "neg_erase_return|erased region is not single-entry single-exit"
    "neg_erase_leak|assigned inside an erased region and read outside"
    "neg_raw_pointer|unsupported"
    "neg_coroutine|reachable Yield outside an await"
    "pos_async|"
    "pos_poll_step||← Future.branchPoll fut"
    "neg_future_escape|a future that holds a mutable borrow is used other than by an await"
    "neg_future_dropped|a future that holds a mutable borrow is dropped without an await"
    "pos_impl|"
    "neg_impl_unsupported|neg_impl_unsupported.rs:7:.*unsupported"
    "neg_local_trait|local trait"
    # A provided method that an impl replaces: its default body is a function of the fields
    # the class declares before it (lean_provided_default), and of the supertrait instances at
    # Self that each instance binds by name (lean_default_super). Anything else is refused.
    "neg_default_later|calls .*T::b, which is no field the class declares before it"
    "neg_default_self|calls itself through its trait"
    "neg_default_self_bound|needs the instance <Self as .*Clone> at Self"
    # An inline const block over Self in such a default body is a definition over the whole
    # instance, which the default body may not ask for.
    "neg_inline_const_default|the default body of Width::wide needs the instance <Self as Width> beyond"
    # The hidden result type of a trait method has no field when it depends on a type parameter of
    # the method or when the method's default body is generated: a call through the class is
    # refused (lean_rpitit has the field).
    "neg_rpitit_generic|call of Src::items_of through the class of its trait, which has no field for it"
    "neg_rpitit_default_body|call of Src::items through the class of its trait, which has no field for it"
    # A generic caller that uses the hidden value through the bounds of the trait would take a
    # binder at the class field's type, which its caller binds at the revealed type.
    "neg_rpitit_bound|an instance at the hidden result type of Src::items, which a definition would take as a binder"
    # Thread locals (Std/ThreadLocal.lean, tls.rs): the lazy form of thread_local!, a method of
    # RefCell or LocalKey without a model, a key whose value cannot live in a cell, a RefMut that
    # ends without its drop, and a LocalKey made by a call of LocalKey::new of the program.
    "neg_tl_lazy|a thread_local! static with a lazy initializer"
    "neg_tl_method|core::cell::RefCell::replace at core::cell::RefCell: no model"
    "neg_tl_try_with|std::thread::local::LocalKey::try_with at std::thread::local::LocalKey: no model"
    "neg_tl_cell_value|mutable reference inside a value"
    "neg_tl_forget|is passed to std::mem::forget, whose body is not generated"
    "neg_tl_new|call of unsafe function std::thread::local::LocalKey::new, which is not listed under unsafe_models"
    # A guard handed to a std function without a model, which the generated file declares opaque:
    # ManuallyDrop::new and MaybeUninit::new (the guard check), Box::leak (a result that borrows
    # no argument). Two statics of one path in two blocks of one function.
    "neg_tl_manually_drop|is passed to std::mem::ManuallyDrop::<T>::new, whose body is not generated"
    "neg_tl_maybe_uninit|is passed to std::mem::MaybeUninit::<T>::new, whose body is not generated"
    "neg_tl_box_leak|holds a mutable reference that borrows no argument"
    "neg_tl_blocks|both map to the Lean name neg_tl_blocks.f.K"
    "neg_default_super_unnamed|which no generated instance and no row of NAMED stands for"
    # Stored futures (dyn_futures): an async block boxed and unsized to dyn Future in a selected
    # function is data of its code and captures (lean_dyn_local). Anything else is refused.
    "neg_dyn_generic|a stored future whose captures or function mention a type parameter"
    "neg_dyn_not_block|a future that is not an async block"
    "neg_dyn_unselected|in a function that the targets key dyn_futures does not select"
    "neg_dyn_recursive|its table would name itself"
    "neg_dyn_model|a dyn future that neg_dyn_model::ext::make makes: only an async block boxed in this body is a stored future"
    "pos_dyn_cell||Types.lean:instance : Commonware.Cell pos_dyn_cell.Slot where"
    "pos_dyn_cell||instance pos_dyn_cell.dynTable_0 : Commonware.DynTable U64 where"
    # A stored future the table does not hold (the old one under the caller's lock, one the
    # caller passes in) runs DynFut.foreign, never a panic. One that another crate makes is
    # refused where it is awaited (neg_dyn_model).
    "pos_dyn_cell||other => Commonware.DynFut.foreign other env"
    "pos_dyn_param_foreign||other => Commonware.DynFut.foreign other env"
    # A shared reference unsized to &dyn Debug, which derive(Debug) hands to the formatter's
    # builders, is the record of the fmt of the impl rustc chose at its referent
    # (lean_debug_derive, pos_debug_dyn_error). Any other unsizing is refused where it is made.
    "neg_dyn_display|neg_dyn_display.rs:6:.*unsupported cast PointerCoercion(Unsize, Implicit) from &u8 to &dyn std::fmt::Display"
    "neg_dyn_debug_box|neg_dyn_debug_box.rs:6:.*unsupported cast PointerCoercion(Unsize, Implicit) from std::boxed::Box<u8> to std::boxed::Box<dyn std::fmt::Debug>"
    "pos_writeback|"
    "pos_ret_carrier||fun v_ p_ => do"
    "pos_ret_ref||fun v_ p_ => do"
    "neg_ret_two|must borrow it from exactly one &mut parameter"
    "pos_fn_mut_arg||let (t"
    "neg_writeback_two|must hold one reference into one argument"
    "neg_carrier_call|a value that holds a mutable reference is passed to a call"
    "pos_carrier_unwrap||core.option.Option.expect"
    "pos_handle||Commonware.Std.Lends.lends|Entry.lends"
    "pos_handle||collect'lend"
    # A handle that ends without its destructor: wrapped, the borrow pass refuses it. Given to
    # mem::forget, which has no model, the vector comes back from the opaque declaration of
    # forget'lend, which no proof can unfold.
    "neg_forget_wrapped|neg_forget_wrapped.rs:6:.*a value that keeps a mutable borrow is used in a way the extractor does not follow"
    # A handle ended without its destructor (emit_body.rs leaks_handle).
    "neg_forget_drain|neg_forget_drain.rs:6:.*core::mem::forget takes a value that keeps a mutable borrow and ends it without its destructor"
    "neg_forget_box_leak|neg_forget_box_leak.rs:5:.*alloc::boxed::Box::leak takes a value that keeps a mutable borrow and ends it without its destructor"
    "neg_forget_item_value|neg_forget_item_value.rs:5:.*a value that keeps a mutable borrow goes by value to a function used as a value"
    "neg_handle_no_model|no hand model says what it leaves in the borrowed place"
    # A std hash map entry stored in another value, which the read-backs of its map do not follow.
    "neg_hash_entry_option|neg_hash_entry_option.rs:7:.*a value that keeps a mutable borrow is used in a way the extractor does not follow"
    # The builder chain of a Debug impl: the DebugStruct keeps a mutable borrow of the Formatter.
    "neg_debug_struct_builder|DebugStruct.* keeps a mutable borrow, and no hand model says what it leaves in the borrowed place"
    "neg_handle_escape|keeps a mutable borrow is used in a way the extractor does not follow"
    # A tuple lends through its one component that keeps the borrow.
    "pos_tuple_handle||Commonware.Std.Lends.lends"
    "neg_tuple_two_handles|a tuple keeps mutable borrows in more than one component"
    # A value that wraps mutable references at type parameters (bytes Limit, Chain, Take) is a
    # handle on each place, read back from the field that holds its reference. A data type with
    # a Drop impl, an enum, a reference in an Option field, two arguments of one type parameter
    # and a wrapper used up by a call are refused.
    "pos_wrapped_chain||.inner.a.inner"
    "neg_wrapped_drop|keeps mutable borrows in a way the extractor does not follow"
    "neg_wrapped_enum|keeps mutable borrows in a way the extractor does not follow"
    "neg_wrapped_field|not the declared type of exactly one of its fields"
    "neg_wrapped_pair|another input or the result of the callee names its type parameter"
    "neg_wrapped_used_up|is used up by a call"
    # Lean writes a reference as its referent, so a callee that puts another reference into a
    # wrapper would read back as a new value of the borrowed place. A callee typed for the
    # wrapper, a bound with impls that could, and a wrapped slice (a window in Lean) are refused.
    # Two fields of one struct are read back each from its own field of the wrapper.
    "neg_wrapped_flip|so it can reach the references"
    "neg_wrapped_swap|so it can reach the references"
    "neg_wrapped_bound|reaches impls that could"
    "neg_wrapped_slice|which Lean writes as a window"
    "pos_wrapped_fields||with v := h.inner.b"
    # A discriminant read as a number: the value rustc gives each variant.
    "pos_discriminant_value||pos_discriminant_value.Location.Small => (-3 : Isize)"
    "pos_by_mut||count'mut"
    "pos_erased_unused||pure"
    "neg_erased_result|the result of erased call"
    "neg_unsafe_call|call of unsafe function"
    "neg_raw_ptr_eq|unsupported type"
    "neg_erased_closure|erased call metrics::scope takes a value that is not inert: .*holds code it can run"
    "pos_erase_tail||let ret : Unit := Unit.unit"
    "pos_drop_generic||core.mem.drop_glue"
    "pos_drop_flag||core.mem.drop_glue_if"
    "pos_drop_parts|||drop_glue"
    "pos_drop_box|||drop_glue"
    "pos_drop_future||core.mem.drop_glue"
    "pos_drop_async||core.mem.drop_glue"
    "pos_drop_one_path||core.mem.drop_glue_if) t7 t10"
    "pos_mem_take||core.default.Default pos_mem_take.W := pos_mem_take.«pos_mem_take::{impl#0}»; core.mem.take (T := pos_mem_take.W)) self"
    "pos_drop_array_parts||let t7 : (Array pos_drop_array_parts.D) := #[t8, t9]|drop_glue"
    "pos_drop_hidden||def pos_drop_hidden.make|drop_glue"
    "pos_drop_hidden_code||core.mem.drop_glue"
    "neg_drop_hidden_unwired|the destructor of D runs its Drop impl, which is not extracted"
    "pos_drop_overwrite||let t26 : Unit ← (letI : core.marker.Destruct pos_drop_overwrite.D := pos_drop_overwrite.D.instDestruct; core.mem.drop_glue) s_1_.d"
    "pos_drop_overwrite||let t27 : Unit ← (letI : core.marker.Destruct pos_drop_overwrite.D := pos_drop_overwrite.D.instDestruct; core.mem.drop_glue) e"
    "pos_drop_overwrite||let t5 : Unit ← (letI : core.marker.Destruct pos_drop_overwrite.D := pos_drop_overwrite.D.instDestruct; core.mem.drop_glue) r"
    "pos_drop_overwrite||let t28 : Unit ← (letI : core.marker.Destruct pos_drop_overwrite.D := pos_drop_overwrite.D.instDestruct; core.mem.drop_glue) e1"
    "pos_drop_glue_fields||Types.lean:  drop_glue x := M.dropParts [core.mem.drop_glue x.a, "
    "pos_drop_glue_fields||Types.lean:(letI : core.marker.Destruct (Option pos_drop_glue_fields.D) := instDestructOption; core.mem.drop_glue) x.b]"
    "pos_bound_pinned||[core.iter.traits.iterator.Iterator.Pinned Impl0 pos_bound_pinned.C]"
    "neg_bound_unpinned|must declare the class core.iter.traits.iterator.Iterator.Item_neg_bound_unpinned_C or core.iter.traits.iterator.Iterator.Pinned"
    # A bound that leaves IntoIter open takes the class Pinned, which carries the iterator type
    # with its declared bound and its destructor: no other binder names that type.
    "pos_bound_into_pinned||[core.iter.traits.collect.IntoIterator.Pinned Impl0 pos_bound_into_pinned.C] (items : Impl0)"
    "neg_bound_into_open_item|fixes \[\"IntoIter\"\] and leaves \[\"Item\"\] open, but the hand class core.iter.traits.collect.IntoIterator.Pinned has the fields"
    # A Pin is looked through only over a reference or a Box (types.rs unpinned): Rust reaches
    # the value pinned behind any other pointer through the Deref and DerefMut of that pointer.
    "neg_pin_dual_poll|neg_pin_dual_poll.rs:27:.*Pin<DualPtr>: a Pin over a pointer that is not a reference or a Box"
    "neg_pin_self_deref_mut|neg_pin_self_deref_mut.rs:21:.*Pin<MyPtr>: a Pin over a pointer that is not a reference or a Box"
    "neg_pin_custom_field|neg_pin_custom_field.rs:14:.*Pin<Counter>: a Pin over a pointer that is not a reference or a Box"
    "neg_pin_generic|neg_pin_generic.rs:6:.*Pin<P>: a Pin over a pointer that is not a reference or a Box"
    "neg_pin_forward|neg_pin_forward.rs:29:.*Pin<MyPtr>: a Pin over a pointer that is not a reference or a Box"
    "neg_bound_into_open_other|neg_bound_into_open_other.rs:6:1: .*IntoIter: std::clone::Clone is on an open associated type of the bound"
    "pos_drop_nested||core.mem.drop_glue_if"
    "pos_wb_outlives||← t13 s"
    "pos_handle_drain||Commonware.Std.Lends.lends"
    "pos_slice_cursor||(fun f g x => do g (← f x))"
    "neg_cursor_other|re-pointed at a place that no write-back model lent out of its own referent"
    "neg_cursor_foreign|re-pointed into another place than its own referent"
    # The local an async fn binds its slice parameter to, re-pointed at another parameter.
    "neg_cursor_async_other|re-pointed at a place that no write-back model lent out of its own referent"
    "pos_split_tail||IndexMut.index_mut (Self := (Array U8)) (Idx := (core.ops.range.RangeFrom Usize))"
    "neg_split_both|must hold one reference into one argument"
    "pos_ret_part||with value := v_"
    "pos_iter_mut||Commonware.Std.LendsItem.back"
    "pos_iter_mut_call||Commonware.Std.LendsItem.back"
    "pos_iter_mut_read||Commonware.Std.LendsItem.back"
    "neg_iter_mut_two|the iterator that lent it moved on"
    "pos_fn_state||pos_fn_state.each'lend"
    "pos_fn_state||Commonware.Std.FnSt.run' g x"
    "neg_fn_state_two|a closure captures more than one mutable reference"
    "neg_fn_state_owns|also owns a value with a destructor"
    "neg_fn_state_moved|a callable with state is used other than by a call, a drop, a move into an extracted function or a capture by a closure"
    "neg_iter_mut_moved|the iterator that lent it moved on"
    "neg_iter_mut_no_model|no hand model says where an item goes back"
    "pos_sort_unstable||core.slice.Slice.sort_unstable"
    "neg_sort_unstable|equal elements can differ"
    "pos_capacity||with_capacity"
    "neg_capacity_box|its Lean type stands for Rust types of other sizes"
    "neg_deque_capacity_box|VecDeque::with_capacity of std::boxed::Box<u8>: its Lean type stands for Rust types of other sizes"
    "pos_deque_capacity_u64|"
    "neg_deque_push_zst|VecDeque::push_back of (): a zero-sized element reaches a length of usize::MAX"
    "neg_deque_push_param|VecDeque::push_back of T: a zero-sized element reaches a length of usize::MAX"
    "neg_reserve_box|Vec::reserve of std::boxed::Box<u8>: its Lean type stands for Rust types of other sizes"
    # A hand model that declares [MemSize X] gets rustc's size of X's argument at each call
    # (exact.rs sized_args; models SizeModel.lean), under the same rules as the calls above.
    "pos_size_decl||(letI : Commonware.Std.MemSize (U64) := ⟨8⟩; pos_size_decl.ext.Table.grow (T := U64))"
    "pos_size_decl||(letI : Commonware.Std.MemSize ((U8 × U16)) := ⟨4⟩; pos_size_decl.ext.Table.grow"
    "neg_size_decl_box|neg_size_decl_box.rs:11:.*Table::grow of std::boxed::Box<u8>: its Lean type stands for Rust types of other sizes"
    "neg_size_decl_value|neg_size_decl_value.rs:11:.*Table::grow is used as a value"
    "neg_size_decl_other|neg_size_decl_other.rs:11:.*its hand model takes the size of (Option T), which is no type parameter of the function"
    # A model of a map's table takes the size of its (K, V) entry: the call binds the size of
    # the Rust tuple, a generic caller takes it as a binder. Any other product is refused.
    "pos_size_pair||(letI : Commonware.Std.MemSize ((U64 × U32)) := ⟨16⟩; pos_size_pair.ext.Map.with_capacity"
    "pos_size_pair||(letI : Commonware.Std.MemSize ((U8 × U8)) := ⟨2⟩; pos_size_pair.ext.Map.with_capacity"
    "pos_size_pair||[Commonware.Std.MemSize ((K × V))]"
    "pos_size_pair||(letI : Commonware.Std.MemSize ((U64 × U64)) := ⟨16⟩; pos_size_pair.generic"
    "neg_size_pair_nested|neg_size_pair_nested.rs:11:.*its hand model takes the size of (K × Option V), which is no type parameter of the function nor a tuple of them"
    "neg_await_handle|an awaited value keeps a mutable borrow inside its type"
    "neg_param_reassign|a mutable reference parameter or capture is assigned as a whole"
    "neg_swap_borrows|a mutable reference is taken to a local that stands for a borrow"
    "neg_swap_handles|passed to a callee that could replace the value"
    "neg_fnmut_state|changes a variable it captured by value"
    "neg_cell|has state that can change behind a shared reference"
    "neg_future_ref|a future that holds a mutable borrow is used other than by an await"
    "neg_ticket_source|is made from a future that is not a ticket"
    "pos_const_erased||» : core.convert.From pos_const_erased.W (Array U64) where"
    "pos_const_erased||pos_const_erased.W.From_alloc_vec_Vec_U16_Global.«from»"
    "neg_const_erased_used|the const parameter N of the impl does not occur in its Lean instance head"
    "pos_instance_head||(self := pos_instance_head.«pos_instance_head::{impl#0}») t5"
    "pos_instance_head||(self := pos_instance_head.«pos_instance_head::{impl#1}») t8"
    "pos_ticket_source||Ticket.from_future"
    "pos_ticket_block||Ticket.from_future"
    "neg_ticket_poll|is made from a future that is not a ticket"
    "pos_lock||pos_lock.ext.Guard.drop guard"
    # A future dropped while it waits runs the drops of what it holds there, and an unpolled
    # one the drops of what it captured (drops_gen.rs, Core/Drops.lean M.withDrops, M.onDrops).
    "pos_guard_await||M.withDrops [pos_guard_await.ext.Guard.drop guard] (Future.await __awaitee)"
    "pos_guard_await||M.onDrops [] (pure ())"
    "pos_guard_capture||M.onDrops [pos_guard_capture.ext.Guard.drop guard_23_] (pure ())"
    "pos_guard_capture||M.withDrops [pos_guard_capture.ext.Guard.drop guard_3_] (Future.await __awaitee)"
    "pos_guard_capture||M.onDrops [] (pure ())"
    "neg_guard_closure|neg_guard_closure.rs:35:5: .*goes into a closure or a trait object"
    "pos_guard_await_path||M.withDrops [(if t33 then pos_guard_await_path.ext.Guard.drop guard else pure ())]"
    "pos_guard_await_two||M.withDrops [pos_guard_await_two.ext.Guard.drop second, pos_guard_await_two.ext.Guard.drop first]"
    "neg_guard_forget|is passed to std::mem::forget, whose body is not generated"
    "pos_guard_std_model||core.marker.Destruct.drop_glue (self := (pos_guard_std_model.ext.Guard.instDestruct : core.marker.Destruct pos_guard_std_model.ext.Guard)) x = pos_guard_std_model.ext.Guard.drop x := rfl"
    "neg_guard_std_nomodel|is passed to .*Vec.*::push, whose body is not generated"
    "neg_guard_model_other|is passed to ext::keep, whose body is not generated"
    "neg_guard_model_closure|neg_guard_model_closure.rs:36:5: .*goes into a closure or a trait object"
    "pos_guard_model_fields||core.marker.Destruct.drop_glue (self := (pos_guard_model_fields.ext.Guard.instDestruct : core.marker.Destruct pos_guard_model_fields.ext.Guard)) x = pos_guard_model_fields.ext.Guard.drop x := rfl"
    "pos_ticket_model_boxed|"
    "pos_ticket_model_await|||M.withDrop"
    # A ticket moved into an await owes no drop after it: Rust drops it finished, and its Lean
    # value is the ticket before its first poll. Until the await its drop is owed.
    "pos_ticket_await_owed||M.onDrops [pos_ticket_await_owed.ext.Ticket.drop t_21_] (pure ())|Ticket.drop __awaitee"
    "pos_ticket_await_part||← pos_ticket_await_part.ext.Ticket.drop p_3_.second|Ticket.drop __awaitee"
    "pos_ticket_unawaited_drop||← pos_ticket_unawaited_drop.ext.Ticket.drop t8|Ticket.drop __awaitee"
    "neg_guard_model_boxed|neg_guard_model_boxed.rs:35:58: .*is passed to std::boxed::Box::<T>::pin, whose body is not generated"
    "pos_atomic||fetch_add"
    "pos_key_evidence||[core.cmp.Ord K] [_root_.Ord K]"
    "pos_intrinsic||pos_intrinsic.saturating_sub|M.unreachable"
    "pos_array_from_slice||core.array.try_from_slice (4 : Usize)"
    "pos_instance_binders||pos_instance_binders.f {B : Type} [core.marker.Destruct B]"
    "pos_portable_paths|"
    "pos_cell_instance||Types.lean:instance {T : Type} [Commonware.Cell T] : Commonware.Cell (pos_cell_instance.Window T) where"
    "pos_cell_instance||Types.lean:instance : Commonware.Cell pos_cell_instance.Phase where"
    # A type parameter that a data type keeps only under the handle of another cell asks for no
    # Cell instance (cells.rs), so the type lives in a cell over a future. A field that stores the
    # parameter asks for its instance. A generic function takes it as a binder, a method of a
    # trait impl other than Drop is refused.
    "pos_cell_param_handle||Types.lean:instance {F : Type} : Commonware.Cell (pos_cell_param_handle.Slot F) where"
    "neg_cell_param_stored|the value under this lock or atomic cannot live in a cell of the world, which holds first-order data only: F is a future or a closure"
    "neg_cell_param_generic||def neg_cell_param_generic.f {T : Type} [Commonware.Cell T]"
    "neg_cell_param_trait|neg_cell_param_trait.rs:27:.*lives in a cell of the world, and T is a type parameter: only a function, a method of an inherent impl or of a Drop impl"
    # A call counts the Cell binders of the declaration it names (extract.rs cells_of). A function
    # of this crate that is not extracted and a trait method take none, so the body behind them is
    # never read, here a body that holds a type the translation refuses.
    "pos_keep_opaque_fn||Decls.lean:opaque pos_keep_opaque_fn.ext.helper {T : Type} (a0 : T) : M T|def pos_keep_opaque_fn.ext.helper"
    "pos_keep_provided||def pos_keep_provided.f {S : Type} [pos_keep_provided.ext.Supply S] (s_1_ : S) : M U32"
    "pos_keep_bodiless||def pos_keep_bodiless.f {T : Type} [pos_keep_bodiless.Read T] (buf : (Array U8))"
    "pos_keep_opaque_method||Decls.lean:opaque pos_keep_opaque_method.ext.Stash.keep {T : Type}|def pos_keep_opaque_method.ext.Stash.keep"
    "neg_keep_hidden|neg_keep_hidden.rs:35:21: .*an instance at the hidden result type of ext::Supply::many"
    "neg_cell_closure|cannot live in a cell of the world.*F is a future or a closure"
    "neg_cell_recursive|cannot live in a cell of the world.*neg_cell_recursive::Node contains itself"
    "pos_forward_mut||let p : U64 ← pos_forward_mut.Counter.Source.peek t"
    "neg_forward_unlisted|an impl of this crate for &mut Counter, which Lean writes as its content Counter"
    "neg_forward_twice|a mutable reference stored inside a value is dereferenced"
    "neg_forward_self_arg|an impl of this crate for &mut Counter, which Lean writes as its content Counter"
    "neg_cell_no_instance|cannot live in a cell of the world.*Duration has no Commonware.Cell instance"
    # A formatter keeps its writer in a cell (cells.rs CELL_ARGS): a writer that cannot live in
    # one is refused, and a local writer of first-order data gets its Cell instance.
    "neg_write_fmt_cell|the value core::fmt::Write::write_fmt keeps cannot live in a cell of the world.*Duration has no Commonware.Cell instance"
    "pos_write_fmt_local||Types.lean:instance : Commonware.Cell pos_write_fmt_local.Log where"
    # The models of BTreeMap, BTreeSet and HashMap compare keys with Lean's Ord and DecidableEq
    # and never hash, and a generated definition takes those instances as binders: a key type
    # whose impls are not std's or derived over plain data is refused (exact.rs evidence).
    "neg_map_key_ord|Ord of .*K at this call"
    "neg_map_key_derived|Ord of .*K at this call"
    "neg_set_key_ord|Ord of .*K at this call"
    "neg_hash_key_eq|of .*K at this call"
    "neg_hash_hasher|BuildHasher of .*Build at this call"
    "neg_generic_key|Ord of .*K at this call"
    # A RangeInclusive walked other than by next where its state can be read (exact.rs
    # range_walk).
    "neg_range_any|a RangeInclusive, or an iterator its caller chooses that may be one, walked by any"
    "neg_range_mut_map|a RangeInclusive, or an iterator its caller chooses that may be one, walked by map"
    "neg_range_generic|a RangeInclusive, or an iterator its caller chooses that may be one, walked by walk"
    "pos_range_next|"
    # A format placeholder with options (exact.rs template).
    "neg_format_options|a format placeholder with options"
    "neg_drop_closure|a closure that captures a value whose destructor can run code"
    "neg_drop_lock|runs no destructor of its value"
    # The rules of a call hold at every call and function item value, and at a type a generic
    # body leaves to its caller (exact.rs call_rules): a helper, an associated type, a function
    # item or a supertrait hides nothing from them.
    # A type parameter of a free function or an inherent method that its body hands to such a
    # model is a need of the function: every call of it is checked (discards.rs callable_needs).
    "neg_closure_generic|is given to wrap, which hands it to a model that cannot run its destructor"
    "pos_closure_need||core.option.Option.unwrap_or_else"
    "neg_closure_need_nested|is given to outer, which hands it to a model that cannot run its destructor"
    # A closure that owns such a parameter carries the need with it (discards.rs captures_passed):
    # the parameter itself, also through a generic helper, and nothing else it owns.
    "pos_closure_captured||core.option.Option.map"
    "neg_closure_captured|is given to Slots::take_map, which hands it to a model that cannot run its destructor"
    "neg_closure_captured_through|is given to Slots::outer, which hands it to a model that cannot run its destructor"
    "neg_closure_captured_value|a closure that captures a value whose destructor can run code is given to std::option::Option::<T>::map"
    "neg_closure_captured_nested|a closure that captures a value whose destructor can run code is given to std::option::Option::<T>::map"
    "neg_closure_captured_trait|a closure that captures a value whose destructor can run code is given to std::option::Option::<T>::map"
    # The function item of a model passed as an argument of a generic helper (discards.rs
    # needs_of_body reads every function item of a body, not only the callee of a call).
    "neg_closure_fn_item_arg|neg_closure_fn_item_arg.rs:22:.*is given to outer, which hands it to a model that cannot run its destructor"
    # The same item through a field of a generic struct, a reference, a struct that a generic
    # function returns, a parameter of an impl, and an async function.
    "neg_closure_item_field|neg_closure_item_field.rs:19:.*is given to outer, which hands it to a model that cannot run its destructor"
    "neg_closure_item_ref|neg_closure_item_ref.rs:16:.*is given to outer, which hands it to a model that cannot run its destructor"
    "neg_closure_item_returned|neg_closure_item_returned.rs:20:.*is given to outer, which hands it to a model that cannot run its destructor"
    "neg_closure_item_impl|neg_closure_item_impl.rs:28:.*run, which takes it as a plain function"
    "neg_closure_item_async|neg_closure_item_async.rs:17:.*is given to outer, which hands it to a model that cannot run its destructor"
    # A function pointer of a model in an associated const of a generic impl, and a trait object
    # made of a model's item: the pointer type is refused, and the item names F where it is made.
    "neg_closure_item_const|neg_closure_item_const.rs:11:5: .*unsupported type fn(std::option::Option<u32>, F) -> bool"
    "neg_closure_item_dyn|neg_closure_item_dyn.rs:15:5: .*is given to outer, which hands it to a model that cannot run its destructor"
    # Function pointers are codes (fnptr.rs): one closed Lean type per pointer type, whose
    # constructors are the functions the crate makes into one in any body, also one that the
    # extraction does not generate. Refused: comparing pointers or casting one to an integer
    # (rustc fixes no address for a function), a pointer type in an exported signature or a pub
    # field, a generic function made into a pointer at a type parameter (each instance is another
    # function), a function that calls itself through a pointer, and an unsafe pointer type.
    "lean_fnptr_unseen||Types.lean:triple"
    "neg_fnptr_eq|neg_fnptr_eq.rs:15:5: .*comparison Eq on values of type fn(u64) -> u64"
    "neg_fnptr_addr|neg_fnptr_addr.rs:9:5: .*unsupported cast PointerExposeProvenance from fn(u64) -> u64 to usize"
    "neg_fnptr_exported|neg_fnptr_exported.rs:8:1: .*which rustc exports"
    "neg_fnptr_field_pub|neg_fnptr_field_pub.rs:5:5: .*which rustc exports"
    "neg_fnptr_generic|neg_fnptr_generic.rs:10:5: .*at a type parameter of its body"
    "neg_fnptr_recurse|neg_fnptr_recurse.rs:6:28: .*a fixed point is written only for a function that calls itself by name"
    "neg_fnptr_unsafe|neg_fnptr_unsafe.rs:8:36: .*an unsafe function pointer"
    # A struct that carries a mutable reference out of a call is a carrier like a tuple
    # (DESIGN.md 4.4): two references, and a carrier passed whole to a call, are refused.
    "neg_carrier_struct_two|neg_carrier_struct_two.rs:25:25: .*must hold one reference into one argument"
    "neg_carrier_struct_passed|neg_carrier_struct_passed.rs:24:5: .*a value that holds a mutable reference is passed to a call"
    "neg_closure_need_inner|is given to wrap, which hands it to a model that cannot run its destructor"
    "neg_closure_need_trait|C, a callable that the caller of this body chooses"
    "neg_closure_opaque|neg_closure_opaque.rs:15:5: .*a closure that captures a value whose destructor can run code is given to std::option::Option::<T>::is_some_and"
    "neg_closure_boxed|a closure that captures a value whose destructor can run code is given to std::boxed::Box::<T>::new"
    "neg_key_impl_binder|Hash of Bad, a where clause of <W<K> as Put> that rustc selects here"
    "neg_range_opaque|walked by any"
    "pos_range_opaque_adapter|"
    "neg_range_item_value|walked by any"
    "neg_key_alias|Eq of <T as Assoc>::Key at this call"
    "neg_hash_generic|Hash of Bad at this call"
    "neg_hasher_generic|BuildHasher of Build at this call"
    "neg_key_supertrait|Hash of Bad at this call"
    "neg_lock_default_value|the value under this lock or atomic cannot live in a cell of the world"
    "neg_fmt_write_cell|the value core::fmt::write keeps cannot live in a cell of the world"
    "neg_drop_lock_generic|runs no destructor of its value Loud"
    # A drop method, then the fields, each its own stack entry (emit_types.rs drop_chain). A
    # value with no field to drop after the method stays one call.
    "pos_drop_wired||drop_glue x := M.dropParts [(do let _ ← core.ops.drop.Drop.drop (self := pos_drop_wired.«pos_drop_wired::{impl#1}») x; pure ()), "
    "pos_drop_wired||let (_, x) ← core.ops.drop.Drop.drop (self := pos_drop_wired.«pos_drop_wired::{impl#0}») x"
    "pos_drop_wired||instance pos_drop_wired.Guard.instDestruct : core.marker.Destruct pos_drop_wired.Guard where"
    "pos_drop_wired_reads||drop_glue x := M.dropParts [(do let _ ← core.ops.drop.Drop.drop"
    # A drop method that may change a field dropped after it: at a panic of the method Rust
    # drops the field as the method left it, and the parts drop the fields of the value the
    # destructor was given (emit_types.rs fields_kept).
    "neg_drop_wired_writes|neg_drop_wired_writes.rs:15:.*may change the field inner, which its destructor drops after it"
    "neg_drop_wired_lends|neg_drop_wired_lends.rs:.*may change self as a whole, which its destructor drops after it"
    "neg_drop_wired_take|neg_drop_wired_take.rs:.*may change the field inner, which its destructor drops after it"
    "neg_drop_wired_enum|neg_drop_wired_enum.rs:.*may change self as a whole, which its destructor drops after it"
    "pos_quiet_instance||Types.lean:instance : @Commonware.Std.QuietDrop pos_quiet_instance.Kind pos_quiet_instance.Kind.instDestruct :="
    # A panic whose message formats a value other than an integer, bool, char, str or String is
    # a call of the model of its core::panicking function (lower.rs message_runs_code); one of
    # those values alone stays a plain panic. A core::fmt impl of another crate without a hand
    # instance is refused where it is selected (exact.rs fmt_model).
    "pos_panic_text|||core.panicking"
    "neg_panic_nomodel|neg_panic_nomodel.rs:.*this panic formats a value of type E into its message.*has no model to run it"
    "neg_panic_nounwind|neg_panic_nounwind.rs:6:.*core::panicking::panic_nounwind, which never unwinds"
    "neg_fmt_stub|neg_fmt_stub.rs:.*::fmt::Debug of [a-z]*::num::ParseIntError: rustc chose.*which no hand model has an instance of"
    # A hand model of a function that owns a value of a type parameter takes its destructor
    # (discards.rs by_value_drops): refused without it, accepted with it, for a function that
    # takes &T, and for a value whose drop runs no code.
    "neg_model_drops|neg_model_drops.rs:14:.*owns a value of T, here Loud, whose drop runs code, and its hand model neg_model_drops.ext.keep takes no destructor of T"
    "neg_model_drops_tuple|neg_model_drops_tuple.rs:13:.*owns a value of T, here Loud, whose drop runs code"
    "pos_model_drops_binder|"
    "pos_model_drops_ref|"
    "pos_model_drops_quiet|"
    # A provided method of a hand class that a hand model defines as a function of its own is
    # such a model (Iterator::fold owns its accumulator), and so is a value of an associated
    # type of a type parameter, which no binder names: refused where its drop runs code. A
    # generic helper is checked at its own call.
    "neg_model_drops_fold|neg_model_drops_fold.rs:20:5: .*std::iter::Iterator::fold owns a value of B, here Loud, whose drop runs code, and its hand model core.iter.traits.iterator.Iterator.fold takes no destructor of B"
    "pos_model_drops_fold_quiet|"
    "neg_model_drops_assoc|neg_model_drops_assoc.rs:21:5: .*owns a value of the associated type <H as ext::Has>::Inner, here Loud, whose drop runs code"
    "neg_model_drops_helper|neg_model_drops_helper.rs:14:5: .*ext::keep owns a value of T, here T, whose drop runs code"
    # The same rule where the value hides: an associated type inside a data type, one that does
    # not normalize in a generic body, an accumulator that is a type parameter of a helper or an
    # impl Trait type, and a call in the body of a closure.
    "neg_model_drops_assoc_nested|neg_model_drops_assoc_nested.rs:21:5: .*owns a value of the associated type <H as ext::Has>::Inner, here Loud, whose drop runs code"
    "neg_model_drops_assoc_generic|neg_model_drops_assoc_generic.rs:21:5: .*owns a value of the associated type <H as ext::Has>::Inner, here <H as ext::Has>::Inner, whose drop runs code"
    "neg_model_drops_fold_generic|neg_model_drops_fold_generic.rs:13:5: .*std::iter::Iterator::fold owns a value of B, here B, whose drop runs code"
    "neg_model_drops_fold_opaque|neg_model_drops_fold_opaque.rs:23:14: .*std::iter::Iterator::fold owns a value of B, here Loud, whose drop runs code"
    "neg_model_drops_fold_closure|neg_model_drops_fold_closure.rs:19:23: .*std::iter::Iterator::fold owns a value of B, here Loud, whose drop runs code"
    # A hand model of a function whose result holds values of a type parameter that it makes by
    # code of its caller takes their destructor (discards.rs built_drops): Rust drops the values
    # made so far when that code panics. Refused without it: <[T]>::to_vec and
    # core::array::from_fn as their models were before they took it (tests/models
    # BuiltDropsModel.lean), and a function of another crate at a type parameter of a generic
    # caller. Accepted with the destructor, and at a type whose drop runs no code.
    "neg_built_to_vec|neg_built_to_vec.rs:30:5: .*to_vec returns values of T, here C, whose drop runs code, and makes them by code of its caller (T: std::clone::Clone).*its hand model alloc.slice.Slice.to_vec takes no destructor of T"
    "neg_built_from_fn|neg_built_from_fn.rs:18:5: .*std::array::from_fn returns values of T, here D<'_>, whose drop runs code, and makes them by code of its caller (F: std::ops::FnMut).*its hand model core.array.from_fn'lend takes no destructor of T"
    "neg_built_drops_generic|neg_built_drops_generic.rs:10:5: .*ext::make_two returns values of T, here T, whose drop runs code"
    "pos_built_drops_binder|"
    "pos_built_drops_quiet|"
    # A trait object formats through its vtable: unknown code, the uninterpreted fmt. An impl of
    # std for a trait object itself and a Box of a concrete type are fixed code (exact.rs fmt_model).
    "pos_fmt_dyn|"
    "neg_fmt_dyn_any|neg_fmt_dyn_any.rs:.*::fmt::Debug of .*dyn .*Any.*which no hand model has an instance of"
    "neg_fmt_box_concrete|neg_fmt_box_concrete.rs:.*::fmt::Debug of .*ParseIntError.*which no hand model has an instance of"
    "neg_std_drop|the destructor of std::os::fd::owned::OwnedFd has no model"
    "neg_nodrop_param|is listed under no_drop, but a value it holds has a destructor that runs code"
    "pos_nodrop_param||pure ret|drop_glue"
    "neg_quiet_glob|matches quiet_drop by a pattern, and its own destructor or a field runs code"
    "pos_quiet_named||pure ret|drop_glue"
    "neg_ticket_atomic|is made from a future that is not a ticket"
    "neg_capacity_loop|neg_capacity_loop.rs:7:13: .*Vec::capacity read more than once in one run of this body"
    "neg_capacity_ref|neg_capacity_ref.rs:4:5: .*does not hold by value in a local"
    "pos_capacity_owned||alloc.vec.Vec.capacity"
    "pos_cap_helper_owned||pos_cap_helper_owned.cap"
    "neg_cap_owned_returned|neg_cap_owned_returned.rs:5:6: .*is used afterwards other than by a shared borrow"
    "neg_cap_owned_take|neg_cap_owned_take.rs:5:28: .*is used afterwards other than by a shared borrow"
    "neg_cap_move_closure|does not hold by value in a local"
    "pos_cap_async_owned||alloc.vec.Vec.capacity"
    "raw_neg_capacity_loop|raw_neg_capacity_loop.rs:7:13: .*Vec::capacity read more than once in one run of this body"
    # A root's callable type parameter bounded by FnMut or Fn is an FnSt over a state type its
    # caller picks (fnstate.rs, captures.rs root_lend_param): calls thread the state, it may go
    # to an extracted function's variant 'lend or be captured by &mut in a closure that keeps it
    # as its state, and its drop runs its destructor. Any other use is refused.
    "pos_fnmut_root_once||Commonware.Std.FnSt.run g ()"
    "pos_fnmut_root_twice||Commonware.Std.FnSt.run g ()"
    "pos_fnmut_root_twice||{Lend_S : Type}"
    "pos_fnmut_root_loop||Commonware.Std.FnSt.run keep"
    "pos_fnmut_root_pass||pos_fnmut_root_pass.twice'lend"
    "pos_fnmut_root_retain||alloc.collections.btree.map.BTreeMap.retain'lend"
    "pos_fnmut_root_retain||pos_fnmut_root_retain.f.closure_0'lend"
    "pos_fnmut_root_retain||Commonware.Std.FnSt.run2 keep"
    "pos_fnmut_root_map||core.option.Option.map'lend"
    "pos_fn_cell_root||Commonware.Std.FnSt.run g ()"
    "neg_fnmut_root_two|neg_fnmut_root_two.rs:2:1: .*a root takes more than one callable with state"
    "neg_fnmut_root_store|a callable with state is used other than by a call, a drop, a move into an extracted function or a capture by a closure"
    "neg_fnmut_root_model|a callable with state is handed to a function that is not an extracted function taking a callable type parameter"
    "neg_fnmut_root_three|a callable with state takes more than two arguments"
    # A closure without state given to such a root is an FnSt over the state () (Std/FnState.lean
    # ofFn1). Refused there: a function item, a closure whose captures have a destructor, and a
    # closure that takes a mutable reference.
    "pos_fnmut_root_caller||Commonware.Std.FnSt.ofFn1"
    "neg_offn_item|neg_offn_item.rs:12:5: .*which is no closure"
    "neg_offn_owned|neg_offn_owned.rs:15:5: .*a closure without state whose captures have a destructor"
    "neg_offn_mutarg|neg_offn_mutarg.rs:10:5: .*a closure without state that takes a mutable reference"
    "pos_fnmut_root_chain||pos_fnmut_root_chain.helper.closure_0'lend"
    "neg_fnmut_root_local_call|neg_fnmut_root_local_call.rs:5:13: .*a reference to a value that keeps a mutable borrow is passed to a callee that could replace the value"
    "neg_fnmut_root_shared_capture|neg_fnmut_root_shared_capture.rs:4:.*a closure captures a shared reference to a callable with state"
    "neg_fnmut_root_shared_call|a callable with state is used other than by a call"
    # A call of a callable with state hands the drops of its unwind edge to the callable, which
    # runs them where it panics (drops_gen.rs sync_lent_site, rdx_uw_fnst). Refused there: a
    # callable that borrows its argument by &mut, which Rust drops as the call left it, and a
    # helper that is no root or a model of a dependency, given a closure that borrows a place
    # its caller drops.
    "neg_fnst_mut_arg|neg_fnst_mut_arg.rs:20:5: .*the callable it calls borrows an argument by &mut"
    "neg_fnst_helper|neg_fnst_helper.rs:26:5: .*it cannot take them as its lent: it takes a callable"
    "neg_fnst_model|neg_fnst_model.rs:22:5: .*Option::map drops a value of type std::vec::Vec<D> that the call borrows by &mut"
    # A closure handed to a root with its maker's drops runs them at its own unwind edges: one
    # that changes the place it borrows through a model that gives no state back is refused.
    "neg_fnst_lent_body|neg_fnst_lent_body.rs:27:9: .*Vec::truncate runs the drops this body was lent"
    # A function that calls itself is the fixed point of its body (assemble.rs fixed_point).
    "neg_fix_generic|reaches itself by a call of itself: its fixed point is written for a function without type parameters"
    "neg_fix_mutual|mutual recursion through definition"
    "neg_fix_closure|mutual recursion through definition"
    # Attacks on the fixed point, each refused where it is made: a trait object of its own impl
    # (the unsizing), two definitions that reach each other through a closure that a model calls,
    # an async body or a stored future, a destructor that reaches itself (a type that names itself
    # and whose drop runs code, a Drop impl whose drop drops a value of its own type), and a
    # recursive method or function that takes its caller's drops as lent (LENT_METHODS,
    # sync_lent).
    "neg_fix_dyn|neg_fix_dyn.rs:[0-9:]* .*unsupported cast PointerCoercion(Unsize"
    "neg_fix_clmap|neg_fix_clmap.rs:[0-9:]* .*mutual recursion through definitions .*g::{closure#0}"
    "neg_fix_async|neg_fix_async.rs:[0-9:]* .*mutual recursion through definitions .*depth::{closure#0}"
    "neg_fix_dynfut|neg_fix_dynfut.rs:[0-9:]* .*mutual recursion through definitions .*depth::{closure#0}"
    "neg_fix_dropglue|neg_fix_dropglue.rs:[0-9:]* .*the drop of List reaches its own destructor again through its field tail"
    "neg_fix_dropnode|neg_fix_dropnode.rs:[0-9:]* .*the drop of Node reaches its own destructor again through its field tail"
    "neg_fix_dropself|neg_fix_dropself.rs:[0-9:]* .*its drop drops a value of its own type, a destructor that reaches itself"
    "neg_fix_dropind|neg_fix_dropind.rs:[0-9:]* .*mutual recursion through definitions"
    "neg_knot_lent|neg_knot_lent.rs:[0-9:]* .*takes the drops of its caller's unwind edge as lent (LENT_METHODS)"
    "neg_fix_lent|neg_fix_lent.rs:[0-9:]* .*a parameter has a default value, as the drops that sync_lent lends it"
    "neg_fnmut_root_recurse|neg_fnmut_root_recurse.rs:6:9: .*a callable with state is handed to a function that is not an extracted function taking a callable type parameter"
    # Rules closed under wrapping (walk.rs): a helper, a closure, a wrapper or a literal does
    # not hide what a rule looks for.
    "neg_cap_helper|neg_cap_helper.rs:5:5: .*does not hold by value in a local"
    "neg_cap_closure|neg_cap_closure.rs:3:16: .*does not hold by value in a local"
    "neg_cap_root_called|neg_cap_root_called.rs:4:5: .*does not hold by value in a local"
    "neg_fnmut_wrap|holds a callable bounded by FnMut and is passed on or captured"
    "neg_fnmut_field_twice|a callable bounded by FnMut is called more than once"
    "neg_fnmut_dyn|a callable bounded by FnMut is called more than once"
    "neg_ticket_unawaited|is made from a future that is not a ticket"
    "neg_ticket_literal|is made from a future that is not a ticket"
    "neg_ticket_option|is made from a future that is not a ticket"
    "neg_ticket_map|is made from a future that is not a ticket"
    # A future under a lock lives in a cell of the world, which every copy of the lock's handle
    # reaches: a ticket may be made next to it. The same future outside a cell is refused.
    "pos_ticket_cell|"
    "neg_ticket_loose|neg_ticket_loose.rs:38:5: .*is made from a future that is not a ticket"
    "neg_guard_wrap|holds a value whose drop has a model and is passed to std::mem::forget"
    "neg_guard_uninit|is passed to std::mem::MaybeUninit"
    "neg_erase_macro|an erased macro region calls"
    "neg_erase_overflow|neg_erase_overflow.rs:5:21: .*an erased macro region computes a value that can panic"
    "neg_erase_cell_arg|erased call observe takes .*Atomic<usize>"
    "neg_io_error_payload|neg_io_error_payload.rs:29:13: .*whose drop runs code, goes into a std::io::Error"
    "neg_dyn_error_payload|whose drop runs code, goes into a std::boxed::Box<dyn std::error::Error"
    "neg_cap_fn_pointer|neg_cap_fn_pointer.rs:3:5: .*does not hold by value in a local"
    "neg_guard_generic_sink|is passed to sink, which can hand it to code whose body is not generated"
    "neg_erase_user_branch|an erased macro region calls"
    "pos_event_drawn||(M.draw >>= fun d => pure (d % 2 == 1))"
    "pos_event_drawn||← U64.sub t5 (1 : U64)"
    "neg_event_unlisted|neg_event_unlisted.rs:22:14: .*runs only when its event is enabled computes a value that can panic"
    "pos_event_quiet|||M.draw"
    "neg_event_arms|the arms of an erased event run different effects"
    "neg_event_branch|every arm of an erased event that has effects branches"
    # The event code a quiet_events entry skips is checked on MIR (config_check.rs): its calls
    # are free of effects to a fixed point, and it panics only at the code the entry lists, each
    # place named by its file and code. No field of an entry names a source line.
    "neg_quiet_panic|neg_quiet_panic.rs:19: the event code that the quiet_events entry neg_quiet_panic::f skips can panic here"
    "neg_quiet_stale|lists a panic at neg_quiet_stale.rs: x & 1, which the event code it skips does not have"
    "neg_quiet_line_pin|the quiet_events entry neg_quiet_line_pin::f names a source line in its field panics"
    "neg_quiet_spaced_pin|the quiet_events entry neg_quiet_spaced_pin::f names a source line in its field panics"
    "neg_quiet_field_pin|the quiet_events entry neg_quiet_field_pin::f names a source line in its field see"
    "neg_quiet_code_twice|lists a panic at neg_quiet_code_twice.rs: x - 1, code that .*neg_quiet_code_twice.rs has on 2 lines"
    "neg_quiet_code_elsewhere|neg_quiet_code_elsewhere.rs:23: the event code that the quiet_events entry neg_quiet_code_elsewhere::f skips can panic here"
    "pos_quiet_moved|||M.draw"
    "neg_quiet_effect|neg_quiet_effect.rs:27:.*listed under quiet_events, and its event code calls bump at .*is the intrinsic atomic"
    "neg_drop_unlisted|the quiet_drop entry neg_drop_unlisted::ext::Buf of \\[neg_drop_unlisted\\]: dropping neg_drop_unlisted::ext::Buf: its Drop impl writes through a pointer.*List neg_drop_unlisted::ext::Buf in the field destructors"
    "neg_drop_stale|lists neg_drop_stale::ext::Plain in its field destructors, which the drop glue of the types it names (neg_drop_stale::ext::Plain) does not reach"
    "pos_drop_weak_leaf||"
    "pos_quiet_pure|||M.draw"
    # Each rule that deletes code or assumes what code does asks one gate (gate.rs).
    "neg_gate_cap_move|neg_gate_cap_move.rs:4:14: .*Vec::capacity read more than once"
    "neg_gate_with_cap_future|Vec::with_capacity of {async block@.*its Lean type stands for Rust types of other sizes"
    "pos_gate_with_cap_struct||alloc.vec.Vec_Global.with_capacity (T := pos_gate_with_cap_struct.WrapBox)"
    "pos_overlap_vec_slice||(T := (Array U8)) (self := pos_overlap_vec_slice.«pos_overlap_vec_slice::{impl#0}») t3"
    "pos_overlap_vec_slice||(T := (alloc.vec.Vec U8 alloc.alloc.Global)) (self := pos_overlap_vec_slice.«pos_overlap_vec_slice::{impl#1}») t3"
    "pos_overlap_binder_met||(Self := (Array U8)) (self := pos_overlap_binder_met.«pos_overlap_binder_met::{impl#1}»)"
    "pos_overlap_binder_met||(Self := (alloc.vec.Vec U8 alloc.alloc.Global)) (self := pos_overlap_binder_met.«pos_overlap_binder_met::{impl#2}»)"
    "neg_uncounted_arc_drop|neg_uncounted_arc_drop.rs:14:.*an Arc over Bomb, whose drop runs code, does not count its references in this crate"
    "neg_uncounted_arc_param|neg_uncounted_arc_param.rs:4:.*an Arc over T, whose drop runs code, does not count its references in this crate"
    "pos_uncounted_arc_listed|"
    # Every async body starts with the drop of its captures, and each await owes what the
    # drop path of its Yield drops, in that order, under rustc's drop flags (drops_gen.rs).
    "pos_fut_drop_flag||M.withDrops [(letI : core.marker.Destruct (Future Unit) := instDestructFuture; core.mem.drop_glue_if) t32 a_4_]"
    "pos_fut_held_param||M.withDrops [(letI : core.marker.Destruct (Future Unit) := instDestructFuture; core.mem.drop_glue_if) t44 a_3_] (Future.await __awaitee_8_)"
    "pos_fut_held_param||M.onDrops [(letI : core.marker.Destruct (Future Unit) := instDestructFuture; core.mem.drop_glue) a_40_, (letI : core.marker.Destruct (Future Unit) := instDestructFuture; core.mem.drop_glue) b_41_] (pure ())"
    # A future that borrows a value by &mut takes the drops of the body that lends it the value
    # as the parameter lent, one function per destructor, and runs them on that value at each
    # await. Its lender passes them where the future is made (drops_gen.rs). gen_cases checks
    # the logs of these bodies against Rust.
    "lean_lent_take||(lent := lent_t15)"
    "lean_lent_relend||(lent := lent_t9)"
    "lean_lent_relend||(lent : List ((Option lean_lent_relend.D) → M Unit) := [])"
    # The wired destructor of a Drop impl follows the Drop impls its fields reach.
    "pos_unknown_drop_listed||Types.lean:instance pos_unknown_drop_listed.Tree.instDestruct : core.marker.Destruct pos_unknown_drop_listed.Tree where"
    "pos_unknown_drop_listed||Types.lean:  drop_glue := Commonware.Std.unknown_drop"
    "neg_wired_missing|neg_wired_missing.rs:18:.*whose Drop impl is not extracted before it"
    "neg_drop_not_root|neg_drop_not_root.rs:11:1: .*the destructor of D runs its Drop impl, which is not extracted"
    # A field of a type that this crate does not generate drops through the Destruct instance
    # of its hand model, the model of its drop glue. Without one the Drop impl is missing.
    "pos_wired_hand_field||(letI : core.marker.Destruct pos_wired_hand_field.ext.Res := pos_wired_hand_field.ext.Res.instDestruct; core.mem.drop_glue) x.r"
    "neg_wired_hand_field|neg_wired_hand_field.rs:17:5: .*the destructor of Outer drops a field that reaches ext::Res, whose Drop impl is not extracted before it"
    # A function item with a rule of its own is refused as a value (exact.rs item_value).
    "neg_cap_fndef|neg_cap_fndef.rs:8:.*capacity is used as a value"
    "neg_arc_clone_value|neg_arc_clone_value.rs:6:.*is used as a value: a call on an Arc"
    # A trait object of an erased trait is inert only when the trait is listed under
    # erased_objects and has no supertrait that is not erased (gate.rs erased_trait_object).
    "neg_erase_dyn_unlisted|neg_erase_dyn_unlisted.rs:22:.*holds a trait object"
    "neg_erase_dyn_super|neg_erase_dyn_super.rs:26:.*holds a trait object"
    "pos_erase_dyn_listed|"
    # A generic definition is translated once. A size that depends on the instantiation is a
    # binder of the definition that each use binds, refused where the use cannot bind it
    # (exact.rs size_need). An atomic that depends on it is refused at that definition or at
    # the use (weak.rs instantiation).
    "neg_with_cap_generic|neg_with_cap_generic.rs:9:.*takes the size of std::boxed::Box<u8> as a binder: its Lean type stands for Rust types of other sizes"
    "pos_size_binder||def pos_size_binder.alloc {T : Type} [Commonware.Std.MemSize ((pos_size_binder.Pair T))]"
    "pos_size_binder||def pos_size_binder.outer {T : Type} [Commonware.Std.MemSize ((pos_size_binder.Pair T))]"
    "pos_size_binder||(letI : Commonware.Std.MemSize ((pos_size_binder.Pair U64)) := ⟨16⟩; pos_size_binder.outer (T := U64))"
    "neg_size_binder_box|neg_size_binder_box.rs:13:.*takes the size of .*Pair<std::boxed::Box<u8>> as a binder: its Lean type stands for Rust types of other sizes"
    "neg_size_binder_closure|neg_size_binder_closure.rs:11:.*Vec::with_capacity of .*Pair<T>: a type parameter decides its size, which only a function or a method of an inherent impl, or a closure or async body made in one, takes as a binder"
    "neg_size_binder_trait|neg_size_binder_trait.rs:16:.*Vec::with_capacity of .*Pair<T>: a type parameter decides its size"
    "neg_with_cap_assoc|neg_with_cap_assoc.rs:11:.*Vec::with_capacity of <A as Tr>::Elem"
    "pos_with_cap_layout|"
    "weak_neg_generic_default|weak_neg_generic_default.rs:10:.*is used at a type that holds an atomic .* in its bound .*std::default::Default>"
    "neg_overlap_binders|neg_overlap_binders.rs:3:1: .*unify once abbreviations unfold: Lean would take one for the other"
    # The clone of a reference is bound around the head of the call (lean_clone_ref). Another
    # use of the same call at the same Lean goal would take it too.
    "neg_clone_ref_meet|neg_clone_ref_meet.rs:19:18: .*the call asks for <&Counted as std::clone::Clone> and for <Counted as std::clone::Clone>, which are both the goal core.clone.Clone neg_clone_ref_meet.Counted in Lean"
    "neg_clone_ref_binder|neg_clone_ref_binder.rs:8:18: .*the call asks for <&T as std::.*> and for <T as std::.*>, which are both the goal core.clone.Clone T in Lean"
    # The impl of IntoIterator for &C is bound around the head of the call to its hand model
    # (lean_ref_into_iter, lean_iter_ref_drop). A C without one, the impl for &mut C, and a call
    # that also asks for the impl by value at the same Lean goal are refused.
    "neg_iter_ref_no_model|neg_iter_ref_no_model.rs:5:14: .*whose iterator borrows from a (alloc.collections.vec_deque.VecDeque U64 alloc.alloc.Global): no hand model declares a named instance of core.iter.traits.collect.IntoIterator.Ref"
    "neg_iter_ref_mut|neg_iter_ref_mut.rs:15:5: .*whose iterator lends mutable references into &mut std::collections::VecDeque<u64>, a type Lean writes as its referent"
    "neg_iter_ref_meet|neg_iter_ref_meet.rs:10:5: .*the call asks for <&std::vec::Vec<u64> as std::iter::IntoIterator> and for <std::vec::Vec<u64> as std::iter::IntoIterator>, which are both the goal core.iter.traits.collect.IntoIterator (alloc.vec.Vec U64 alloc.alloc.Global) in Lean"
    # A drop of a value that holds a reference to a value whose drop runs code, where Lean's
    # destructor of the whole would drop the referent: a pair, a binder, a field.
    "neg_drop_ref_pair|neg_drop_ref_pair.rs:13:1: .*a drop of (Bomb, &Bomb) would run in Lean the destructor of the value that &Bomb points to"
    "neg_drop_ref_binder|neg_drop_ref_binder.rs:16:5: .*a drop of std::vec::IntoIter<&Bomb> would run in Lean the destructor of the value that &Bomb points to"
    "neg_drop_ref_field|neg_drop_ref_field.rs:12:5: .*the field p of type (Bomb, &'a Bomb) is dropped with its value, and its drop would run in Lean the destructor of the value that &'a Bomb points to"
    # A local impl for a type that Lean writes as its content has no instance of its own.
    "neg_wrapper_impl|neg_wrapper_impl.rs:18:5: .*an impl of this crate for std::boxed::Box<S>, which Lean writes as its content S"
    "lean_overlap_use_binder|lean_overlap_use_binder.rs:29:14: .*an impl of this crate for &\[T\], which Lean writes as its content \[T\]"
    # Every type of a bound counts for the weak switch, also another argument and a projection.
    "neg_weak_into|neg_weak_into.rs:10:5: .*convert is used at a type that holds an atomic .* in its bound <usize as std::convert::Into<"
    "neg_weak_assoc|neg_weak_assoc.rs:17:5: .*mk is used at a type that holds an atomic .* in its bound <std::sync::atomic::Atomic<usize> as std::default::Default>"
    "neg_weak_hrtb|neg_weak_hrtb.rs:18:5: .*mk is used at a type that holds an atomic .* in its bound <std::sync::atomic::Atomic<usize> as Make<"
    # A conversion into a wrapper is the identity in Lean: only one that moves or copies bytes. A
    # counted Arc of a slice whose elements are not Copy takes the hand instance that clones each
    # element (the row of NAMED), an Arc that is its content is refused.
    "pos_arc_from_slice||Commonware.Std.instFromArcSliceClone"
    "neg_rc_from_slice|neg_rc_from_slice.rs:13:5: .*rustc chose an impl of From<&\[Bomb\]> for std::rc::Rc<\[Bomb\]>: Lean writes"
    "neg_arc_from_mut_slice|neg_arc_from_mut_slice.rs:14:5: .*rustc chose an impl of From<&mut \[Bomb\]> for std::sync::Arc<\[Bomb\]>: Lean writes"
    "neg_arc_from_slice_copy|neg_arc_from_slice_copy.rs:13:5: .*rustc chose an impl of From<&\[Loud\]> for std::sync::Arc<\[Loud\]>, which clones each element"
    "neg_from_slice_uncounted|neg_from_slice_uncounted.rs:11:26: .*rustc chose an impl of From<&\[Bomb\]> for std::sync::Arc<\[Bomb\]>, which clones each element"
    "pos_wrapper_from_move|"
    "pos_overlap_binder_unmet||» : pos_overlap_binder_unmet.Size Usize where"
    "pos_shadow_param||let t8 : (Array U8) := buf_2_"
    "pos_quiet_field_drop||Types.lean:instance pos_quiet_field_drop.Q.instDestruct [core.marker.Destruct pos_quiet_field_drop.D] : core.marker.Destruct pos_quiet_field_drop.Q where"
    "neg_gate_guard_future|is passed to sneak, which can hand it to code whose body is not generated"
    "neg_gate_io_error_into|a value of type ext::Payload, whose drop runs code, goes into a std::io::Error"
    "neg_gate_erase_closure_arg|erased call metrics::sink takes a value that is not inert: .*holds code it can run"
    "neg_gate_erase_generic|erased call metrics::record takes a value that is not inert: a value of type &T holds a type parameter"
    "neg_gate_ticket_poison|a ext::Ticket is made from a future that is not a ticket"
    "neg_error_question|whose drop runs code, goes into a std::result::Result"
    "neg_nodrop_field|is listed under no_drop, but its definition is generated"
    "neg_no_reason|has no reason: write it as"
    # Raw memory (DESIGN.md 4.7). A case whose name starts with raw_ has memory = ["raw"].
    "raw_pos_add||Commonware.Raw.add t3 t4.val.toNat"
    "raw_pos_add||Stubs.lean:import Commonware.Std.RawDrops"
    "raw_neg_add_u32|raw pointer arithmetic on a pointee that is not u8"
    "raw_pos_ref_field||(Commonware.Raw.Ref.field r (fun v => v.refs))"
    "raw_pos_ref_field||← Commonware.Raw.Ref.get t3"
    "raw_pos_ref_return||: M (Commonware.Raw.Ref raw_pos_ref_return.Record (core.sync.atomic.Atomic Usize))"
    "raw_pos_ref_return||core.sync.atomic.Atomic_Usize.fetch_add r1"
    "raw_neg_ref_mixed|a reference from a raw pointer and an ordinary one meet at one place"
    "raw_neg_raw_field|raw pointer to a field"
    "raw_pos_box||Commonware.Raw.boxIntoRaw (T := raw_pos_box.Record) "
    "raw_pos_box||Types.lean:instance : Commonware.Cell raw_pos_box.Record where"
    "raw_neg_box_from_raw|call of unsafe function alloc::boxed::Box_Global::from_raw of another crate, which has no row"
    "raw_pos_from_raw_parts||Commonware.Raw.fromRawParts t3 t6.val.toNat"
    "raw_pos_static||Commonware.Raw.staticSlice t2"
    "raw_neg_as_ptr|as_ptr of a slice value"
    "raw_pos_copy_from||Commonware.Raw.copyFromValue"
    "raw_neg_copy_raw|copy between two raw regions"
    "raw_neg_ptr_copy|typed raw read or write core::ptr::copy has no row"
    "raw_neg_ptr_read|typed raw read or write core::ptr::read has no row"
    "raw_neg_deref_read|typed raw read or write through a raw pointer has no row"
    "raw_neg_transmute|transmute has no row"
    "raw_neg_assume_init|MaybeUninit::assume_init of another crate, which has no row"
    "raw_pos_adopt||Commonware.Raw.adoptVec vec_2_ cap.val.toNat"
    "raw_neg_capacity_twice|raw_neg_capacity_twice.rs:3:13: .*Vec::capacity read more than once in one run of this body"
    "raw_pos_capacity_kept||raw_pos_capacity_kept.adopt t8 t4"
    "raw_pos_slice_mut||let t19 : Unit ← t20 t5"
    "raw_pos_slice_mut||let x_ ← t10 v_"
    "raw_pos_capacity_kept||let cap : Usize := vec_cap"
    "raw_pos_capacity_kept_called||raw_pos_capacity_kept_called.adopt"
    "raw_neg_capacity_noread|takes its capacity from the caller, needs exactly one capacity read"
    "raw_neg_capacity_changed|raw_neg_capacity_changed.rs:12:5: .*is used other than by that call"
    "raw_neg_capacity_branch|needs its capacity read before the call on every path"
    "raw_neg_capacity_value|so it can only be called directly"
    "raw_neg_capacity_trait|raw_neg_capacity_trait.rs:16:20: .*read at raw_neg_capacity_trait.rs:13:8: .*is used afterwards"
    "raw_neg_capacity_push|raw_neg_capacity_push.rs:4:5: .*is used afterwards other than by a shared borrow"
    "raw_neg_capacity_other|raw_neg_capacity_other.rs:4:19: .*does not hold by value in a local"
    "raw_neg_cap_helper|raw_neg_cap_helper.rs:4:5: .*does not hold by value in a local"
    "raw_neg_capacity_other_twice|raw_neg_capacity_other_twice.rs:4:13: .*Vec::capacity read more than once in one run of this body"
    "raw_pos_abort||M.abort"
    "raw_pos_fence||Commonware.Raw.fence t2.toSync"
    "raw_neg_atomic_weak|atomic method core::sync::atomic::Atomic_MutPtrT::compare_exchange_weak has no row"
    "raw_neg_atomic_swap|atomic method core::sync::atomic::Atomic_MutPtrT::swap has no row"
    "raw_neg_layout_extend|Layout::extend takes or returns a raw pointer, a NonNull or a Layout and has no row"
    "raw_neg_realloc|call of unsafe function alloc::alloc::realloc of another crate, which has no row"
    "raw_neg_wrapping|raw pointer arithmetic core::ptr::const_ptr::ConstPtrT::wrapping_add has no row"
    "raw_neg_offset_from|raw pointer arithmetic core::ptr::const_ptr::ConstPtrT::offset_from has no row"
    "raw_neg_exposed|int-to-pointer cast with provenance"
    "raw_neg_int_cast|int-to-pointer cast with provenance"
    "raw_pos_variant||(Commonware.Raw.Ref.variant x3 (fun v => match v with "
    "raw_pos_variant||let r2 ← Commonware.Raw.Ref.get x1"
    "raw_pos_drop_impl||instance raw_pos_drop_impl.Buf.instDestruct : core.marker.Destruct raw_pos_drop_impl.Buf where"
    "raw_pos_drop_impl||raw_pos_drop_impl.Buf.Drop.drop (self : raw_pos_drop_impl.Buf) : M (Unit × raw_pos_drop_impl.Buf)"
    "raw_neg_unsafe_extern|call of unsafe function alloc::vec::Vec::set_len of another crate, which has no row"
    "raw_pos_unsafe_local||raw_pos_unsafe_local.twice"
    "raw_pos_get_mut||let v1 ← t7 slot_3_"
    "raw_pos_downcast||_ => M.ub"
    "raw_neg_shared_owner|a destructor Rust runs that the model would skip: a shared owner alloc::rcs::arc::Arc over Guard"
    "raw_neg_discard|a destructor Rust runs that the model would skip: alloc::collections::vec_deque::VecDeque::truncate"
    "raw_pos_opaque_callee|||def raw_pos_opaque_callee.ext.g"
    "pos_lending_field||as_mut := fun a0 => do let (r, wb, _) ← pos_lending_field.B.AsMut_alloc_vec_Vec.as_mut a0; pure (r, wb)"
    "pos_no_field_skip||  n := pos_no_field_skip.A.Src.n|  items :="
    "neg_no_field_call|neg_no_field_call.rs:8:5: .*call of ext::Src::items through the class of its trait, which has no field for it"
    # The Arc that counts (arcs.rs). A case whose name starts with arc_ has memory = ["raw", "arc"].
    "arc_pos_counted||(g : (Commonware.Std.Arc arc_pos_counted.Guard))"
    "arc_pos_counted||Commonware.Std.Arc.val"
    "arc_pos_content|||Commonware.Std.Arc"
    "arc_pos_rows||Commonware.Std.Arc.new"
    "arc_pos_rows||Commonware.Std.Arc.downgrade"
    "arc_pos_rows||Commonware.Std.Arc.Weak.upgrade"
    "arc_pos_rows||pure Commonware.Std.Arc.Weak.new"
    "arc_pos_rows||pure (Commonware.Std.Arc.ptr_eq"
    "arc_neg_count|Arc::strong_count of an Arc over Guard that counts its references has no row"
    "arc_neg_ptr_eq_content|ptr_eq observes the sharing of an Arc over u64"
    "arc_neg_upgrade_content|Weak::upgrade observes the sharing of an Arc over u64"
    "neg_upgrade_no_switch|Weak::upgrade observes the sharing of an Arc over u64"
    "arc_pos_listed||pure (Commonware.Std.Arc.ptr_eq"
    "arc_neg_boundary|an Arc over T counts its references, and here it is an Arc over u64"
    "arc_neg_lock_in_arc|runs no destructor of its value"
    "arc_pos_counted||Stubs.lean:import Commonware.Std.Arc"
    "arc_pos_counted|||Stubs.lean:class core.clone.Clone"
    # Weak atomics (weak.rs). A case whose name starts with weak_ has memory = ["weak"].
    # The weak switch is chosen function by function (weak, atomic_cells), never by default.
    "atomics_neg_unlisted|an atomic access in atomics_neg_unlisted::f, in a crate with the memory switch weak: list the function under weak"
    "atomics_neg_both|atomics_neg_both::f is listed under both weak and atomic_cells"
    "atomics_pos_cells|||Commonware.Sync.Weak."
    "atomics_pos_split||Commonware.Sync.Weak.fetch_add"
    "atomics_pos_split||core.sync.atomic.Atomic_U64.fetch_add t2"
    "weak_pos_relaxed||Commonware.Sync.Weak.fetch_add"
    "weak_pos_relaxed||(1 : U64) Commonware.Weak.Ord.rlx"
    "weak_pos_relaxed|||core.sync.atomic.Atomic_U64.fetch_add"
    "weak_pos_acquire||Commonware.Weak.Ord.acq"
    "weak_pos_acquire||Commonware.Sync.Weak.load"
    "weak_pos_release||(1 : U8) Commonware.Weak.Ord.rel"
    "weak_pos_acqrel||(2 : Usize) Commonware.Weak.Ord.acqRel"
    "weak_pos_cas||(1 : U64) Commonware.Weak.Ord.acqRel Commonware.Weak.Ord.rlx"
    "weak_pos_relaxed||Stubs.lean:import Commonware.Core.WeakSync"
    "weak_neg_param|weak_neg_param.rs:5:5: .*the ordering of this atomic access is not a compile-time constant"
    "weak_neg_branch|the ordering of this atomic access is not a compile-time constant"
    "weak_neg_seqcst|a SeqCst atomic access in a crate with weak atomics"
    "weak_neg_cas_seqcst|a SeqCst atomic access in a crate with weak atomics"
    "weak_pos_seqcst_listed||Commonware.Sync.Weak.load t2 Commonware.Weak.Ord.sc"
    "weak_neg_method|atomic method core::sync::atomic::Atomic_U64::fetch_max has no weak operation"
    "weak_pos_fence||Commonware.Sync.Weak.fence Commonware.Weak.Ord.acq"
    "rawweak_pos_fence||Commonware.Sync.Weak.fence Commonware.Weak.Ord.rel|Commonware.Raw.fence"
    "weak_neg_fence_seqcst|weak_neg_fence_seqcst.rs:5:5: .*a SeqCst atomic access in a crate with weak atomics"
    "weak_neg_fence_param|the ordering of this atomic access is not a compile-time constant"
    "weak_neg_compiler_fence|core::sync::atomic::compiler_fence has no weak operation"
    "weak_pos_default||Commonware.Sync.Weak.new (0 : U64)|Default.default"
    "weak_pos_default||Commonware.Sync.Weak.new false"
    "weak_pos_from||Commonware.Sync.Weak.new|From.from"
    "weak_neg_fn_value|the atomic operation core::sync::atomic::Atomic_U64::load is used as a value"
    "weak_neg_cas_weak|atomic method core::sync::atomic::Atomic_U64::compare_exchange_weak has no weak operation"
    "weak_pos_get_mut||Commonware.Sync.Weak.get_mut"
    "rawweak_neg_ptr_new|Atomic_MutPtrT::new: AtomicPtr has no weak operation"
    "rawweak_neg_ptr_load|Atomic_MutPtrT::load: AtomicPtr has no weak operation"
    "rawweak_neg_ptr_store|Atomic_MutPtrT::store: AtomicPtr has no weak operation"
    "rawweak_neg_ptr_get_mut|Atomic_MutPtrT::get_mut: AtomicPtr has no weak operation"
    "rawweak_neg_ptr_cas|Atomic_MutPtrT::compare_exchange: AtomicPtr has no weak operation"
    # The strict rule (stats.rs): no instance is left to Lean's search at a goal that holds a type
    # Lean writes as its content, unless a rule shows that Lean's choice there is rustc's impl.
    # pos_strict_silent is a guarded case below: it needs the real model of Option::map_or.
    "pos_strict_glue|"
    "pos_strict_forward|"
    "neg_strict_rival|neg_strict_rival.rs:23:5: .*is left to Lean's search, and the goal holds a &"
    "neg_strict_sole|neg_strict_sole.rs:18:5: .*is left to Lean's search, and the goal holds a &, which Lean writes as its content: no rule shows that Lean's choice there is rustc's impl (the hand instances instance : (neg_strict_sole.ext.Tr (neg_strict_sole.ext.Foo ?0)) meet the goal, and no row of NAMED says that one of them models it"
    "neg_strict_named_meet|which are both the goal core.convert.From alloc.string.String alloc.string.String in Lean"
    "pos_strict_named||alloc.string.String.instFromStr"
    # The rule holds at every goal, not only at a wrapper: Vec<T>, [T; N] and [T] are Array T.
    "neg_strict_shared_head|is left to Lean's search: no rule shows that Lean's choice there is rustc's impl (the hand instances alloc.vec.instDefaultVec meet the goal, and no row of NAMED says that one of them models it"
    "pos_strict_shared_named||alloc.vec.instDefaultVec"
    "pos_strict_heads_apart|"
    "pos_strict_forward_ref|"
    "neg_strict_rival_provided|neg_strict_rival_provided.rs:6:5: .*the goal holds a Box, which Lean writes as its content: no rule shows that Lean's choice there is rustc's impl (the hand instances alloc.string.instCloneString meet the goal, and no row of NAMED says that one of them models it"
    # A std type over an allocator other than the global one (types.rs Cx::custom_allocator),
    # and an item of the crate over an allocator parameter (emit_fn.rs binder_list): Lean
    # writes both as over the global allocator, and the allocator's own code would be skipped.
    "neg_alloc_box|neg_alloc_box.rs:.*a type over the allocator Loud, not the global one"
    "neg_alloc_vec|neg_alloc_vec.rs:.*a type over the allocator Loud, not the global one"
    "neg_alloc_arc|neg_alloc_arc.rs:.*a type over the allocator Loud, not the global one"
    "neg_alloc_generic|neg_alloc_generic.rs:.*the parameter A is bounded by Allocator"
    "neg_alloc_supertrait|neg_alloc_supertrait.rs:.*the parameter T is bounded by Allocator"
    "neg_alloc_global|neg_alloc_global.rs:.*the crate sets a global allocator"
)

# Generated files must not name a path of this machine (portable.rs). An absolute path is a
# slash at the start of a line or after a space, a tab, a bracket, a backquote, a double quote,
# an equals sign or an at sign.
absolute_paths() {
    grep -rnE '(^|[ 	(`"=@])/[A-Za-z0-9_.-]+/' "$1" | head -3
}

# Sets file and text from an expected text: the generated file it names first, or Funs.lean.
in_file() {
    if [[ "$1" =~ ^(Stubs|Types|Decls|Funs)\.lean:(.*)$ ]]; then
        file="${BASH_REMATCH[1]}.lean"
        text="${BASH_REMATCH[2]}"
    elif [[ "$1" =~ ^visibility\.txt:(.*)$ ]]; then
        file=visibility.txt
        text="${BASH_REMATCH[1]}"
    else
        file=Funs.lean
        text="$1"
    fi
}

# Writes the configuration of case name to $tmp/targets.toml.
# Items of a module ext stand for another crate: they are declared, not extracted.
# ext::Ticket is a future that reads a stored reply. ext::Mutex is a lock and ext::Guard its
# guard, whose drop has a model. A generic ext::Mutex<T> is a handle to a cell that holds a T.
# A case may name more roots in inputs/NAME.roots, as a list of quoted patterns.
write_config() {
    local name="$1" extra="" keys
    [ -f "$here/inputs/$name.roots" ] && extra=", $(tr -d '\n' < "$here/inputs/$name.roots")"
    printf '[%s]\nroots = ["%s::f"%s]\nopaque = ["%s::ext::* | test: another crate"]\ntickets = ["%s::ext::Ticket | test"]\ncells = ["%s::ext::Mutex | test", "core::sync::atomic::* | test"]\nholders = ["%s::ext::Mutex | test"]\nforwards = ["%s::ext::Source | test"]\ndrop_models = ["%s::ext::Guard | test"]\nerase = ["%s::observe | test", "%s::metrics::* | test"]\n' "$name" "$name" "$extra" "$name" "$name" "$name" "$name" "$name" "$name" "$name" "$name" > "$tmp/targets.toml"
    [ "${name#raw_}" != "$name" ] && printf 'memory = ["raw"]\n' >> "$tmp/targets.toml"
    [ "${name#arc_}" != "$name" ] && printf 'memory = ["raw", "arc"]\n' >> "$tmp/targets.toml"
    [ "${name#weak_}" != "$name" ] && printf 'memory = ["weak"]\nweak = ["%s::* | test"]\n' "$name" >> "$tmp/targets.toml"
    [ "${name#rawweak_}" != "$name" ] && printf 'memory = ["raw", "weak"]\nweak = ["%s::* | test"]\n' "$name" >> "$tmp/targets.toml"
    # A case may add keys of its own, in inputs/NAME.toml. A key it gives replaces the one above.
    if [ -f "$here/inputs/$name.toml" ]; then
        keys="$(sed -n 's/^\([a-z_]*\) = .*/\1/p' "$here/inputs/$name.toml" | paste -sd'|')"
        [ -n "$keys" ] && grep -vE "^($keys) = " "$tmp/targets.toml" > "$tmp/own.toml" && mv "$tmp/own.toml" "$tmp/targets.toml"
        cat "$here/inputs/$name.toml" >> "$tmp/targets.toml"
    fi
    # A case may import more test models, listed in inputs/NAME.imports.
    [ -f "$here/inputs/$name.imports" ] && printf 'imports = [%s]\n' "$(tr -d '\n' < "$here/inputs/$name.imports")" >> "$tmp/targets.toml"
    return 0
}

# The four generated files of an output directory as one text, without their imports. The guard
# of a generated file (Core/ExtractedGuard.lean) hides instances for the rest of the file it runs
# in, so the joined text leaves it out: the statements appended after it need Lean's search. The
# build of verification/lean checks the guard on the generated files, and guard_mutants.py checks
# the guard itself.
joined_parts() {
    for part in Stubs Types Decls Funs; do
        grep -v -E '^(import |extracted_no_search|extracted_end$|attribute \[-instance\] )' "$1/$part.lean"
    done
}

# Runs the driver on inputs/NAME.rs with the hand models of the directory given. A first run
# writes rustc's drop elaboration of the input, which the extraction takes its drops from.
extract_case() {
    local name="$1" models="$2"
    # The input is named by its absolute path, as cargo names a file outside the workspace.
    # The working directory is the one place it is made relative against.
    rm -rf "$tmp/out" "$tmp/ctables" && mkdir -p "$tmp/ctables"
    # A case with a field table of its own, inputs/NAME.fields.toml, extracts with it.
    if [ -f "$here/inputs/$name.fields.toml" ]; then
        export COMMONWARE_EXTRACT_FIELDS="$here/inputs/$name.fields.toml"
    else
        unset COMMONWARE_EXTRACT_FIELDS
    fi
    (cd "$here/inputs" && COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" COMMONWARE_EXTRACT_OUT="$tmp/out" \
        COMMONWARE_EXTRACT_MODELS="$models" COMMONWARE_DROPS2_WRITE="$tmp/ctables" \
        "$driver" --edition 2021 --crate-type lib --crate-name "$name" -C overflow-checks=on -C debug-assertions=on \
        --emit=metadata --out-dir "$tmp" "$here/inputs/$name.rs") > "$tmp/$name.tables.log" 2>&1
    (cd "$here/inputs" && COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" COMMONWARE_EXTRACT_OUT="$tmp/out" \
        COMMONWARE_EXTRACT_MODELS="$models" COMMONWARE_DROPS2_GEN="$tmp/ctables" \
        "$driver" --edition 2021 --crate-type lib --crate-name "$name" -C overflow-checks=on -C debug-assertions=on \
        --emit=metadata --out-dir "$tmp" "$here/inputs/$name.rs") > "$tmp/$name.log" 2>&1
}

failed=0
# The unit tests of the driver's own functions (cargo test of the extractor crate).
if (cd "$here/.." && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target/extractor" cargo test --quiet) > "$tmp/unit.log" 2>&1; then
    echo "ok   unit_tests"
else
    echo "FAIL unit_tests"; grep -E 'panicked|FAILED|error' "$tmp/unit.log" | head -5; failed=1
fi
for case in "${cases[@]}"; do
    IFS='|' read -r name want has lacks <<< "$case"
    write_config "$name"
    # The hand models of the inputs are the instance heads in tests/models.
    extract_case "$name" "$here/models/Commonware/Std"
    status=$?
    if [ -z "$want" ]; then
        if [ $status -ne 0 ]; then
            echo "FAIL $name: expected success"; grep 'error' "$tmp/$name.log" | head -3; failed=1
        elif [ -n "$(absolute_paths "$tmp/out")" ]; then
            echo "FAIL $name: output names an absolute path"; absolute_paths "$tmp/out"; failed=1
        elif [ "$name" = pos_portable_paths ] \
            && ! grep -qF '<rust>/library/core/src/cmp.rs' "$tmp/out/$name/Decls.lean"; then
            echo "FAIL $name: Decls.lean lacks the portable location of the core impl"; failed=1
        elif [ -n "$has" ] && in_file "$has" && ! grep -qF -- "$text" "$tmp/out/$name/$file"; then
            echo "FAIL $name: $file lacks: $text"; failed=1
        elif [ -n "$lacks" ] && in_file "$lacks" && grep -qF -- "$text" "$tmp/out/$name/$file"; then
            echo "FAIL $name: $file has: $text"; failed=1
        else
            echo "ok   $name"
        fi
    elif [ $status -eq 0 ]; then
        echo "FAIL $name: accepted, expected: $want"; failed=1
    elif ! grep -q "commonware-extractor: .*$want" "$tmp/$name.log"; then
        echo "FAIL $name: wrong error, expected: $want"; grep 'commonware-extractor' "$tmp/$name.log" | head -3; failed=1
    else
        echo "ok   $name"
    fi
done

# Two crates. The crate that defines a data type writes its Cell instance and the parameters the
# instance asks an instance of (reqs.txt "cell" lines), and a crate that imports the type checks
# those arguments only (cells.rs). A root that names a data type in full generates the type
# without a function.
xcell_config() {
    printf '[%s]\nroots = [%s]\nopaque = ["%s::ext::* | test: another crate"]\ncells = ["%s::ext::Mutex | test"%s]\nholders = ["%s::ext::Mutex | test"]\n' "$1" "$2" "$1" "$1" "${3:-}" "$1" > "$tmp/targets.toml"
}
xcell_case() {
    local name="$1"
    shift
    # A first run writes rustc's drop elaboration, which the extraction takes its drops from.
    rm -rf "$tmp/xtables" && mkdir -p "$tmp/xtables"
    (cd "$here/inputs" && COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" COMMONWARE_EXTRACT_OUT="$tmp/xout" \
        COMMONWARE_EXTRACT_MODELS="$here/models/Commonware/Std" COMMONWARE_DROPS2_WRITE="$tmp/xtables" \
        "$driver" --edition 2021 --crate-type lib --crate-name "$name" -C overflow-checks=on -C debug-assertions=on \
        --emit=metadata --out-dir "$tmp" "$@" "$here/inputs/$name.rs") > "$tmp/$name.tables.log" 2>&1
    (cd "$here/inputs" && COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" COMMONWARE_EXTRACT_OUT="$tmp/xout" \
        COMMONWARE_EXTRACT_MODELS="$here/models/Commonware/Std" COMMONWARE_DROPS2_GEN="$tmp/xtables" \
        "$driver" --edition 2021 --crate-type lib --crate-name "$name" -C overflow-checks=on -C debug-assertions=on \
        --emit=metadata --out-dir "$tmp" "$@" "$here/inputs/$name.rs") > "$tmp/$name.log" 2>&1
}
rm -rf "$tmp/xout"
xcell_config xcell_a '"xcell_a::Slot", "xcell_a::Plain"'
if ! xcell_case xcell_a; then
    echo "FAIL xcell_a: expected success"; grep 'error' "$tmp/xcell_a.log" | head -3; failed=1
elif ! grep -qF 'instance {F : Type} : Commonware.Cell (xcell_a.Slot F) where' "$tmp/xout/xcell_a/Types.lean" \
    || ! grep -qxF "$(printf 'cell\txcell_a.Slot')" "$tmp/xout/xcell_a/reqs.txt" \
    || ! grep -qxF "$(printf 'cell\txcell_a.Plain\t0')" "$tmp/xout/xcell_a/reqs.txt"; then
    echo "FAIL xcell_a: the Cell instances of Slot and Plain or their cell lines are missing"; failed=1
else
    echo "ok   xcell_a"
fi
xcell_cases=(
    "xcell_b_pos|"
    "xcell_b_neg|the value under this lock or atomic cannot live in a cell of the world.*F is a future or a closure"
)
for case in "${xcell_cases[@]}"; do
    IFS='|' read -r name want <<< "$case"
    xcell_config "$name" "\"$name::f\"" ', "xcell_a::ext::Mutex | test"'
    printf 'imports = ["Commonware.Extracted.xcell_a.Funs"]\n' >> "$tmp/targets.toml"
    xcell_case "$name" --extern "xcell_a=$tmp/libxcell_a.rmeta"
    status=$?
    if [ -z "$want" ] && [ $status -ne 0 ]; then
        echo "FAIL $name: expected success"; grep 'error' "$tmp/$name.log" | head -3; failed=1
    elif [ -n "$want" ] && [ $status -eq 0 ]; then
        echo "FAIL $name: accepted, expected: $want"; failed=1
    elif [ -n "$want" ] && ! grep -q "commonware-extractor: .*$want" "$tmp/$name.log"; then
        echo "FAIL $name: wrong error, expected: $want"; grep 'commonware-extractor' "$tmp/$name.log" | head -3; failed=1
    else
        echo "ok   $name"
    fi
done

# Two crates. A root whose callable has state is written in the form of a variant 'lend under its
# own name, and its crate lists it in reqs.txt ("lend" lines, captures.rs lend_param_of). A crate
# that calls it passes an FnSt: a closure without state as an FnSt over the state () (ofFn1), a
# closure that keeps a mutable borrow as its own FnSt, read back after the call. A function item
# is refused there.
printf '[xlend_a]\nroots = ["xlend_a::fill"]\n' > "$tmp/targets.toml"
if ! xcell_case xlend_a; then
    echo "FAIL xlend_a: expected success"; grep 'error' "$tmp/xlend_a.log" | head -3; failed=1
elif ! grep -qxF "$(printf 'lend\txlend_a.fill\t0')" "$tmp/xout/xlend_a/reqs.txt"; then
    echo "FAIL xlend_a: the lend line of fill is missing"; failed=1
else
    echo "ok   xlend_a"
fi
xlend_cases=(
    "xlend_b_pos||xlend_a.fill (Commonware.Std.FnSt.ofFn1 t2)"
    "xlend_b_mut||Commonware.Std.Lends.lends t4"
    "xlend_b_neg|xlend_b_neg.rs:7:5: .*which is no closure|"
)
for case in "${xlend_cases[@]}"; do
    IFS='|' read -r name want pat <<< "$case"
    printf '[%s]\nroots = ["%s::f"]\nimports = ["Commonware.Extracted.xlend_a.Funs"]\n' "$name" "$name" > "$tmp/targets.toml"
    xcell_case "$name" --extern "xlend_a=$tmp/libxlend_a.rmeta"
    status=$?
    if [ -z "$want" ] && { [ $status -ne 0 ] || ! grep -qF "$pat" "$tmp/xout/$name/Funs.lean"; }; then
        echo "FAIL $name: expected success with $pat"; grep 'error' "$tmp/$name.log" | head -3; failed=1
    elif [ -n "$want" ] && ! grep -q "commonware-extractor: .*$want" "$tmp/$name.log"; then
        echo "FAIL $name: expected: $want"; grep 'commonware-extractor' "$tmp/$name.log" | head -3; failed=1
    else
        echo "ok   $name"
    fi
done

# Two crates. A generic function takes the size of a type as a binder (exact.rs size_need) and
# writes it in reqs.txt ("size" lines). A crate that calls it binds rustc's size of the type at
# its call, or is refused where the type stands for Rust types of other sizes.
printf '[xsize_a]\nroots = ["xsize_a::alloc"]\n' > "$tmp/targets.toml"
if ! xcell_case xsize_a; then
    echo "FAIL xsize_a: expected success"; grep 'error' "$tmp/xsize_a.log" | head -3; failed=1
elif ! grep -qF '[Commonware.Std.MemSize ((xsize_a.Pair T))]' "$tmp/xout/xsize_a/Funs.lean" \
    || ! grep -q "^size$(printf '\t')xsize_a.alloc$(printf '\t')" "$tmp/xout/xsize_a/reqs.txt"; then
    echo "FAIL xsize_a: the size binder of alloc or its line in reqs.txt is missing"; failed=1
else
    echo "ok   xsize_a"
fi
xsize_cases=(
    "xsize_b_pos||(letI : Commonware.Std.MemSize ((xsize_a.Pair U64)) := ⟨16⟩; xsize_a.alloc (T := U64))"
    "xsize_b_neg|takes the size of .*Pair<std::boxed::Box<u8>> as a binder: its Lean type stands for Rust types of other sizes"
)
for case in "${xsize_cases[@]}"; do
    IFS='|' read -r name want has <<< "$case"
    printf '[%s]\nroots = ["%s::f"]\nimports = ["Commonware.Extracted.xsize_a.Funs"]\n' "$name" "$name" > "$tmp/targets.toml"
    xcell_case "$name" --extern "xsize_a=$tmp/libxsize_a.rmeta"
    status=$?
    if [ -z "$want" ] && [ $status -ne 0 ]; then
        echo "FAIL $name: expected success"; grep 'error' "$tmp/$name.log" | head -3; failed=1
    elif [ -n "$has" ] && ! grep -qF -- "$has" "$tmp/xout/$name/Funs.lean"; then
        echo "FAIL $name: Funs.lean lacks: $has"; failed=1
    elif [ -n "$want" ] && [ $status -eq 0 ]; then
        echo "FAIL $name: accepted, expected: $want"; failed=1
    elif [ -n "$want" ] && ! grep -q "commonware-extractor: .*$want" "$tmp/$name.log"; then
        echo "FAIL $name: wrong error, expected: $want"; grep 'commonware-extractor' "$tmp/$name.log" | head -3; failed=1
    else
        echo "ok   $name"
    fi
done

# Two crates. A function of another extracted crate made into a pointer of this crate: the arm of
# the call names that crate's generated function, and the joined Lean of both crates proves the
# value of the Rust run (tests/lean/xfn_b.lean). A pointer of this crate handed to a function of
# the other crate whose declared signature names the pointer type is refused there (fnptr.rs
# foreign_use).
printf '[xfn_a]\nroots = ["xfn_a::inc"]\n' > "$tmp/targets.toml"
if ! xcell_case xfn_a; then
    echo "FAIL xfn_a: expected success"; grep 'error' "$tmp/xfn_a.log" | head -3; failed=1
else
    echo "ok   xfn_a"
fi
xfn_cases=(
    "xfn_b||| .«xfn_a::inc» => (xfn_a.inc)"
    "xfn_b_neg|xfn_b_neg.rs:9:5: .*names the function pointer type fn(u64) -> u64 in its declared type|"
)
for case in "${xfn_cases[@]}"; do
    IFS='|' read -r name want has <<< "$case"
    printf '[%s]\nroots = ["%s::f"]\nimports = ["Commonware.Extracted.xfn_a.Funs"]\n' "$name" "$name" > "$tmp/targets.toml"
    xcell_case "$name" --extern "xfn_a=$tmp/libxfn_a.rmeta"
    status=$?
    if [ -z "$want" ] && [ $status -ne 0 ]; then
        echo "FAIL $name: expected success"; grep 'error' "$tmp/$name.log" | head -3; failed=1
    elif [ -n "$has" ] && ! grep -qF -- "$has" "$tmp/xout/$name/Funs.lean"; then
        echo "FAIL $name: Funs.lean lacks: $has"; failed=1
    elif [ -n "$want" ] && [ $status -eq 0 ]; then
        echo "FAIL $name: accepted, expected: $want"; failed=1
    elif [ -n "$want" ] && ! grep -q "commonware-extractor: .*$want" "$tmp/$name.log"; then
        echo "FAIL $name: wrong error, expected: $want"; grep 'commonware-extractor' "$tmp/$name.log" | head -3; failed=1
    elif [ -z "$want" ] && ! {
        { grep -h '^import ' "$tmp/xout/xfn_a/Stubs.lean" "$tmp/xout/$name/Stubs.lean" | grep -v 'Commonware.Extracted.xfn_a' | sort -u
          joined_parts "$tmp/xout/xfn_a"; joined_parts "$tmp/xout/$name"; cat "$here/lean/$name.lean"; } > "$tmp/$name.lean"
        (cd "$here/../../lean" && ${LAKE:-lake} env lean "$tmp/$name.lean") > "$tmp/$name.lean.log" 2>&1
    }; then
        echo "FAIL $name: Lean rejects the joined files"; grep -E 'error' "$tmp/$name.lean.log" | head -3 | cut -c1-300; failed=1
    else
        echo "ok   $name"
    fi
done

# A build without debug assertions would drop debug_assert! from the extracted code.
printf '[pos_basic]\nroots = ["pos_basic::f"]\n' > "$tmp/targets.toml"
COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" COMMONWARE_EXTRACT_OUT="$tmp/out" \
    "$driver" --edition 2021 --crate-type lib --crate-name pos_basic -C overflow-checks=on \
    -C debug-assertions=off --emit=metadata --out-dir "$tmp" "$here/inputs/pos_basic.rs" > "$tmp/no_debug.log" 2>&1
if grep -q "commonware-extractor: .*debug assertions are off" "$tmp/no_debug.log"; then
    echo "ok   neg_no_debug_assertions"
else
    echo "FAIL neg_no_debug_assertions: accepted a build without debug assertions"; failed=1
fi

# The page of what the extractor trusts (config_check.rs page) refuses an entry that no lookup of
# the extraction matched and an entry with a wildcard in its crate name, and accepts the table
# without them.
page_case() {
    local name="$1" table="$2" want="$3"
    printf '[pos_basic]\nroots = ["pos_basic::f"]\n%b' "$table" > "$tmp/targets.toml"
    rm -f "$tmp/stats"
    rm -rf "$tmp/ptables" && mkdir -p "$tmp/ptables"
    COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" COMMONWARE_EXTRACT_OUT="$tmp/out" COMMONWARE_DROPS2_WRITE="$tmp/ptables" \
        "$driver" --edition 2021 --crate-type lib --crate-name pos_basic -C overflow-checks=on \
        -C debug-assertions=on --emit=metadata --out-dir "$tmp" "$here/inputs/pos_basic.rs" > "$tmp/$name.tables.log" 2>&1
    COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" COMMONWARE_EXTRACT_OUT="$tmp/out" COMMONWARE_EXTRACT_STATS="$tmp/stats" \
        COMMONWARE_DROPS2_GEN="$tmp/ptables" \
        "$driver" --edition 2021 --crate-type lib --crate-name pos_basic -C overflow-checks=on \
        -C debug-assertions=on --emit=metadata --out-dir "$tmp" "$here/inputs/pos_basic.rs" > "$tmp/$name.log" 2>&1
    "$driver" --trusted-rules "$tmp/targets.toml" "$tmp/stats" > /dev/null 2> "$tmp/$name.page"
    local status=$?
    if [ -z "$want" ] && [ $status -eq 0 ]; then
        echo "ok   $name"
    elif [ -n "$want" ] && [ $status -ne 0 ] && grep -q -- "$want" "$tmp/$name.page"; then
        echo "ok   $name"
    else
        echo "FAIL $name: expected ${want:-success}"; head -3 "$tmp/$name.page"; failed=1
    fi
}
page_case neg_page_dead 'cells = ["pos_basic::Nothing | test: names no item"]\n' "targets.toml:3: the cells entry pos_basic::Nothing of \[pos_basic\] matches no item"
page_case neg_page_crate 'cells = ["*::Nothing | test: any crate"]\n' "has a wildcard in its crate name"
page_case pos_page_live '' ""

# The table of weak.rs: every operation of core::sync::atomic, found by DefId, is a weak
# operation or refused. 109 are weak: new, load, store, swap, compare_exchange, get_mut,
# Default::default and From::from of the 11 atomics of bool and the integers, fetch_add and
# fetch_sub of the 10 integer ones, and fence.
printf '[weak_pos_fence]\nroots = ["weak_pos_fence::f"]\nmemory = ["weak"]\n' > "$tmp/targets.toml"
rm -rf "$tmp/wtables" && mkdir -p "$tmp/wtables"
(cd "$here/inputs" && COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" COMMONWARE_EXTRACT_OUT="$tmp/out" \
    COMMONWARE_DROPS2_WRITE="$tmp/wtables" "$driver" --edition 2021 --crate-type lib \
    --crate-name weak_pos_fence -C overflow-checks=on -C debug-assertions=on --emit=metadata \
    --out-dir "$tmp" "$here/inputs/weak_pos_fence.rs") > "$tmp/weak_table.tables.log" 2>&1
(cd "$here/inputs" && COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" COMMONWARE_EXTRACT_OUT="$tmp/out" \
    COMMONWARE_DROPS2_GEN="$tmp/wtables" \
    COMMONWARE_EXTRACT_WEAK_TABLE="$tmp/weak-table.txt" "$driver" --edition 2021 --crate-type lib \
    --crate-name weak_pos_fence -C overflow-checks=on -C debug-assertions=on --emit=metadata \
    --out-dir "$tmp" "$here/inputs/weak_pos_fence.rs") > "$tmp/weak_table.log" 2>&1
weak_rows=$(grep -c ' | Commonware\.Sync\.Weak\.' "$tmp/weak-table.txt" 2>/dev/null)
other_rows=$(grep -vc ' | Commonware\.Sync\.Weak\.\| | refused: ' "$tmp/weak-table.txt" 2>/dev/null)
if [ "$weak_rows" = 109 ] && [ "$other_rows" = 0 ] \
    && grep -q '^std::sync::atomic::fence | .*Commonware\.Sync\.Weak\.fence' "$tmp/weak-table.txt" \
    && grep -q '^<std::sync::atomic::Atomic<u64> as std::default::Default>::default | .*| Commonware\.Sync\.Weak\.new (0 : U64)$' "$tmp/weak-table.txt" \
    && grep -q '^<std::sync::atomic::Atomic<bool> as std::default::Default>::default | .*| Commonware\.Sync\.Weak\.new false$' "$tmp/weak-table.txt" \
    && grep -q '^<std::sync::atomic::Atomic<u8> as std::convert::From<u8>>::from | .*| Commonware\.Sync\.Weak\.new, orderings at \[\]$' "$tmp/weak-table.txt" \
    && grep -q '^std::sync::atomic::compiler_fence | .*refused' "$tmp/weak-table.txt"; then
    echo "ok   weak_table"
else
    echo "FAIL weak_table: weak rows $weak_rows, rows neither weak nor refused $other_rows"; failed=1
fi

# Cases that need the select macro, bytes, parking_lot or tokio are modules of the crate
# tests/select. Each run builds that crate with the driver and extracts the function f of one
# module.
select_cases=(
    "pos_select||(Future.selectAll (Future.selectPollWith Future.branchPoll (Future.selectPollWith Future.branchPoll Future.branchPoll)) (fun s => [M.cancel (Prod.fst s), M.cancel (Prod.fst (Prod.snd s)), M.cancel (Prod.snd (Prod.snd s))])"
    # A branch whose drop runs code drops where its last poll left it, one stack entry per
    # branch. tests/lean/select_pos_select_drops*.lean state the logs that cargo test checks.
    "pos_select_loser||(fun s => [M.cancel (Prod.fst s), M.cancel (Prod.snd s)])"
    "pos_select_drops3||(fun s => [M.cancel (Prod.fst s), M.cancel (Prod.fst (Prod.snd s)), M.cancel (Prod.snd (Prod.snd s))])"
    "pos_select_drops4||(fun s => [M.cancel (Prod.fst s), M.cancel (Prod.fst (Prod.snd s)), M.cancel (Prod.fst (Prod.snd (Prod.snd s))), M.cancel (Prod.snd (Prod.snd (Prod.snd s)))])"
    # A function pointer under a parking_lot Mutex, called through the guard and replaced through
    # it (fnptr.rs): tests/lean/select_pos_fnptr_lock.lean states the value that cargo test checks.
    "pos_fnptr_lock||"
    # The residency lists of the paged cache: an AHashMap read with get, written with insert and
    # remove, and popped through a std hash_map entry of the map it dereferences to, whose read-backs
    # state the type of that map (tests/lean/select_pos_residency.lean states the value that cargo
    # test checks).
    "pos_residency||"
    # The select owns its tuple of branch futures: it drops it once, as the polls left it, after
    # its await, at a panic of a branch's poll (a generated poll hands back its state), or when the
    # frame is dropped while it waits, before the frame's values (tests/lean/select_pos_select_
    # handback.lean states the logs that cargo test checks). A branch that hides a data type with a
    # destructor behind impl Future would drop it inside its poll at a panic: refused (poll.rs
    # hidden_uses).
    "pos_select_handback||Future.selectPollWith Future.branchPoll select_cases.pos_select_handback.Take.Future.poll"
    # The select attacked from the sides its tuple can drop from: a handler that panics, a branch
    # drop that panics, a loop, a select inside a branch, an abort while a panic unwinds, a value
    # that drops its later parts before that abort, a computation that unwinds inside its poll,
    # and branches that never wake the task (tests/lean/select_pos_select_attack.lean).
    "pos_select_attack||select_cases.pos_select_attack.Take.Future.poll"
    # An await of a model that panics with its state as left, whose drop runs code, in a body
    # that unwind_edges selects: refused (drops_gen.rs AWAIT_HANDS_BACK).
    "neg_await_receiver|the await model tokio.sync.oneshot.Receiver.await is not known to owe nothing once its poll panicked"
    "neg_select_hidden|hides neg_select_hidden::Held.*, a future that is a data type whose drop runs code, and this statement uses it other than by an await"
    # Drop glue: one stack entry per field, after the drop method of a Drop impl, and a struct
    # field is one entry that runs its own. tests/lean/select_pos_glue_*.lean state the logs at
    # the abort that cargo test checks.
    "pos_glue_panics||drop_glue x := M.dropParts ["
    "pos_glue_wired_panics||drop_glue x := M.dropParts [(do let _ ← core.ops.drop.Drop.drop"
    "pos_glue_nested_panics||drop_glue x := M.dropParts ["
    "neg_select_borrow|a future that holds a mutable borrow is used other than by an await"
    "neg_select_pattern|a select! branch with a pattern that can fail is not recognised"
    "neg_select_tokio|a select that is not written as commonware_macros::select! is not recognised"
    "neg_bufmut_slice|chunk_mut at a value-backed BufMut: bytes::buf::buf_mut::BufMut::chunk_mut at &mut \\[u8\\] has no row"
    "neg_chunk_mut_value|chunk_mut at a value-backed BufMut: bytes::buf::buf_mut::BufMut::chunk_mut at &mut \\[u8\\] has no row"
    "neg_chunk_mut_generic|BufMut::chunk_mut at B, a buffer that the caller of this body chooses"
    # The model of a lock keeps its value in a cell and follows parking_lot's raw lock
    # (cells.rs check_call), and so does a oneshot channel's (cells.rs CELL_ARGS).
    "neg_lock_cell|the value under this lock or atomic cannot live in a cell of the world.*Duration has no Commonware.Cell instance"
    "neg_lock_default_cell|the value under this lock or atomic cannot live in a cell of the world.*Duration has no Commonware.Cell instance"
    "neg_rwlock_cell|the value under this lock or atomic cannot live in a cell of the world.*Duration has no Commonware.Cell instance"
    "neg_lock_raw|lock_api::mutex::Mutex over the raw lock .*Spin"
    "neg_oneshot_cell|the value tokio::sync::oneshot::channel keeps cannot live in a cell of the world.*Duration has no Commonware.Cell instance"
    # A method that reaches itself through the instance of its own impl (BytesMut::put of a
    # Take of the buffer, as ReplayBuf::copy_to_bytes) is the fixed point of its body, and put
    # gives back the Take it uses up (assemble.rs fixed_point, borrows.rs Back::Wrapped).
    # tests/lean/select_pos_put_take.lean states the values that cargo test checks.
    "pos_put_take||Commonware.M.fix select_cases.pos_put_take.Src.Buf.copy_to_bytes.body"
    "pos_put_recurse||Commonware.M.fix select_cases.pos_put_recurse.Src.Buf.copy_to_bytes.body"
    "pos_put_take2||Commonware.RawBytes.BytesMut.put'lend"
    # put of a Chain: Buf for Chain and Buf::chain have no model, so the call of chain is refused
    # (stubgen.rs no_model).
    "neg_put_chain|Buf::chain of the crate bytes has no model"
    "neg_knot_generic|reaches itself through the instance of its own impl: its fixed point is written for a function without type parameters"
    "neg_knot_two|mutual recursion through definition"
    "neg_put_ref|BufMut::put of a mutable reference through its type parameter"
    # The models of a hashbrown table that read the size of the element (exact.rs sized_args,
    # ALIGNED; test models SizeModel.lean) get rustc's size, and an element aligned to at most
    # 8 bytes.
    "pos_table_size||(letI : Commonware.Std.MemSize (U64) := ⟨8⟩; hashbrown.table.HashTable"
    "neg_table_align|HashTable::with_capacity of neg_table_align::Wide: rustc aligns it to 16 bytes, and the model takes the control bytes of the table to align to the group width"
    # Impls of std that generated code reached without a model bind the hand models of NAMED
    # and run to Rust's values (tests/lean/select_pos_std_*.lean). A tuple of three, whose impl no
    # row names while the model of the pair meets its Lean goal, is refused.
    "pos_std_default_pair||instDefaultProd"
    "neg_std_default_triple|no row of NAMED says that one of them models it"
    "pos_std_len||core.iter.traits.exact_size.ExactSizeIterator.len"
    "pos_std_step_sum||core.iter.traits.iterator.Iterator.step_by"
    "pos_std_try_from||instTryFromU16Usize"
    # Iterator::flat_map runs the model of FlatMap (Std/Flatten.lean) at an inner type that is an
    # iterator IntoIterator gives back and no OneShot type (exact.rs flat_map_inner), and Range
    # walks u32 by the model of Step (tests/lean/select_pos_std_flat_map*.lean,
    # select_pos_std_range_u32.lean). Any other inner type is refused at the call.
    "pos_std_flat_map||core.iter.adapters.flatten.instIteratorFlatMap"
    "pos_std_flat_map_map||core.iter.adapters.flatten.instIteratorFlatMap"
    "neg_std_flat_map_vec|its IntoIterator gives another iterator type"
    "neg_std_flat_map_once|it is OneShot, for which core specializes next"
    "neg_std_flat_map_param|it names a type that its caller chooses"
    "neg_std_flat_map_impl|as std::iter::Iterator> at std::iter::FlatMap.*it names a type that its caller chooses"
    "pos_std_range_u32||instStepU32"
    # Code of another crate without a model is refused at its first use, with its location: a
    # function that no hand model defines (stubgen.rs no_model), and an impl whose stub would
    # leave a method uninterpreted (overlap.rs resolve), at a call through its class, at the
    # bound of a generic callee, at From and at a comparison.
    "neg_dep_unwrap_or|unwrap_or_default of the crate core has no model"
    "neg_dep_option_xor|xor of the crate core has no model"
    "neg_std_skip_hint|Iterator::skip of the crate core has no model"
    "neg_dep_slice_inclusive|no hand instance models it"
    "neg_dep_bound_inclusive|no hand instance models it"
    "neg_dep_vec_from_slice|no hand instance models it"
    "neg_dep_option_lt|no hand instance models it"
    # A drop and replace through the reference of a lock_api MutexGuard whose old value panics:
    # Rust unlocks the mutex with the new value in it, and so does the guard the leaf drops, the
    # holder of drops_gen.rs local_refills. tests/lean/select_rr_mutex.lean states the values that
    # cargo test checks.
    "rr_mutex||"
)
toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "$here/../rust-toolchain.toml")"
(cd "$here/select" && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target/select-cases" cargo "+$toolchain" test --quiet) > "$tmp/select-rust.log" 2>&1 \
    && echo "ok   select_cases: cargo test" || { echo "FAIL select_cases: cargo test"; grep -E 'panicked|error' "$tmp/select-rust.log" | head -3; failed=1; }
for case in "${select_cases[@]}"; do
    IFS='|' read -r name want has <<< "$case"
    printf '[select_cases]\nroots = ["select_cases::%s::f"]\n' "$name" > "$tmp/targets.toml"
    # A case may add keys of its own, in select/NAME.toml. A key it gives replaces the one above.
    if [ -f "$here/select/$name.toml" ]; then
        keys="$(sed -n 's/^\([a-z_]*\) = .*/\1/p' "$here/select/$name.toml" | paste -sd'|')"
        [ -n "$keys" ] && grep -vE "^($keys) = " "$tmp/targets.toml" > "$tmp/own.toml" && mv "$tmp/own.toml" "$tmp/targets.toml"
        cat "$here/select/$name.toml" >> "$tmp/targets.toml"
    fi
    # A case that lists test models in select/NAME.imports runs against the test models.
    models="$here/../../lean/Commonware/Std"
    if [ -f "$here/select/$name.imports" ]; then
        models="$here/models/Commonware/Std"
        printf 'imports = [%s]\n' "$(tr -d '\n' < "$here/select/$name.imports")" >> "$tmp/targets.toml"
    fi
    rm -rf "$tmp/out" "$tmp/stables" && mkdir -p "$tmp/stables"
    # A first run writes rustc's drop elaboration, which the extraction takes its drops from.
    (cd "$here/select" \
        && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target/select-cases" cargo "+$toolchain" clean --quiet -p select_cases \
        && RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER="$driver" COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" \
            COMMONWARE_EXTRACT_OUT="$tmp/out" COMMONWARE_DROPS2_WRITE="$tmp/stables" CARGO_TARGET_DIR="$target/select-cases" \
            cargo "+$toolchain" check --lib) > "$tmp/$name.tables.log" 2>&1
    (cd "$here/select" \
        && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target/select-cases" cargo "+$toolchain" clean --quiet -p select_cases \
        && RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER="$driver" COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" \
            COMMONWARE_EXTRACT_OUT="$tmp/out" COMMONWARE_DROPS2_GEN="$tmp/stables" CARGO_TARGET_DIR="$target/select-cases" \
            COMMONWARE_EXTRACT_MODELS="$models" \
            cargo "+$toolchain" check --lib) > "$tmp/$name.log" 2>&1
    status=$?
    out="$tmp/out/select_cases"
    if [ -z "$want" ]; then
        if [ $status -ne 0 ]; then
            echo "FAIL $name: expected success"; grep 'error' "$tmp/$name.log" | head -3; failed=1
        # grep reads the files itself: under pipefail, a pipe into grep -q fails whenever grep
        # finds the text and stops reading before the writer of the pipe is done. Decls.lean
        # holds the stubs, which a crate without one does not write.
        elif [ -n "$has" ] && ! grep -qsF -- "$has" "$out/Types.lean" "$out/Funs.lean" "$out/Decls.lean"; then
            echo "FAIL $name: output lacks: $has"; failed=1
        elif [ -f "$here/lean/select_$name.lean" ] && ! {
            { grep '^import ' "$out/Stubs.lean"; joined_parts "$out"; cat "$here/lean/select_$name.lean"; } > "$tmp/select_$name.lean"
            (cd "$here/../../lean" && ${LAKE:-lake} env lean "$tmp/select_$name.lean") > "$tmp/select_$name.lean.log" 2>&1; }; then
            echo "FAIL $name: Lean rejects the generated file or its check"; grep -E 'error' "$tmp/select_$name.lean.log" | head -3 | cut -c1-300; failed=1
        else
            echo "ok   $name"
        fi
    elif [ $status -eq 0 ]; then
        echo "FAIL $name: accepted, expected: $want"; failed=1
    elif ! grep -q "commonware-extractor: .*$want" "$tmp/$name.log"; then
        echo "FAIL $name: wrong error, expected: $want"; grep 'commonware-extractor' "$tmp/$name.log" | head -3; failed=1
    else
        echo "ok   $name"
    fi
done
# Cases that need the bytes crate are modules of the crate tests/memory, extracted with
# memory = ["raw", "bytes"] (DESIGN.md 4.7).
memory_cases=(
    "mem_pos_slice||Commonware.RawBytes.Bytes.slice t"
    "mem_pos_slice||.start.val.toNat (some t"
    "mem_pos_slice_inclusive||else Usize.add t"
    "mem_neg_slice_range|range type not resolvable"
    "mem_pos_as_ptr||Commonware.RawBytes.Bytes.asPtr"
    "mem_neg_slice_ref|no row for Bytes method slice_ref"
    "mem_neg_from_owner_vec|the owner type is not local, or its as_ref does not end in from_raw_parts"
    "mem_pos_from_owner||Commonware.RawBytes.Bytes.fromOwner memory_cases.mem_pos_from_owner.View.as_ref_at"
    "mem_pos_from_owner||← Commonware.Raw.fromRawPartsAt t"
    "mem_pos_from_owner||instance memory_cases.ownerDrops : Commonware.RawBytes.OwnerDrops"
    # The last drop of a Bytes whose tag no owner type of the table has, and of a Bytes that an
    # owner's destructor drops, runs the table of the other owners, which the crate's instance
    # takes as callerOwners (assemble.rs owner_drops).
    "mem_pos_from_owner||def memory_cases.ownerDropsOver (other : Commonware.RawBytes.OwnerDrops) : Commonware.RawBytes.OwnerDrops := ⟨fun tag v =>"
    "mem_pos_from_owner||  memory_cases.ownerDropsOver Commonware.RawBytes.callerOwners"
    "mem_pos_from_owner||  letI : Commonware.RawBytes.OwnerDrops := other<<  Commonware.RawBytes.OwnerDrops.dropOwner (self := other) tag v⟩"
    "mem_pos_owner_nested||  letI : Commonware.RawBytes.OwnerDrops := other<<Option memory_cases.mem_pos_owner_nested.Wrap"
    "mem_pos_owner_two||Option memory_cases.mem_pos_owner_two.First<<Option memory_cases.mem_pos_owner_two.Second"
    "mem_pos_owner_two||Option memory_cases.mem_pos_owner_two.Second<<  Commonware.RawBytes.OwnerDrops.dropOwner (self := other) tag v⟩"
    # A caller's Bytes dropped here goes through the crate's table, whose other tags run the
    # table it is built over; an owner type with type arguments is refused (one tag for all).
    "mem_pos_owner_foreign||Option memory_cases.mem_pos_owner_foreign.Mine<<  Commonware.RawBytes.OwnerDrops.dropOwner (self := other) tag v⟩"
    "mem_pos_owner_foreign||  memory_cases.ownerDropsOver Commonware.RawBytes.callerOwners"
    "mem_neg_owner_generic|the owner type takes type arguments"
    "mem_pos_ref_as_ptr||Commonware.RawBytes.Bytes.asPtr r"
    "mem_neg_bytes_mut|no row for BytesMut method capacity"
    "mem_neg_bytes_buf|bytes::buf::buf_impl::Buf::advance needs impl bytes::buf::buf_impl::Buf for bytes::bytes::Bytes, which has no row"
    "mem_neg_bytes_buf_generic|needs impl bytes::buf::buf_impl::Buf for bytes::bytes::Bytes, which has no row"
    "mem_pos_bytes_mut||let (t10, t18) ← Commonware.RawBytes.BytesMut.extendFromSlice out t12"
    "mem_pos_bytes_mut||← Commonware.RawBytes.BytesMut.freeze t16"
    "mem_pos_to_vec||Commonware.RawBytes.Bytes.toVec Commonware.RawBytes.OwnerDrops.dropOwner t"
    "mem_neg_from_owner_field|mem_neg_from_owner_field.rs:15:5: .*as_ref does not end in from_raw_parts: its body calls no from_raw_parts"
    "mem_neg_from_owner_sub|as_ref does not end in from_raw_parts: the slice it makes is not the value it returns"
    "mem_neg_chunk_mut_vec|chunk_mut at a value-backed BufMut"
    "mem_neg_limit_vec|a value-backed BufMut: the adapter writes through its chunk_mut"
    "mem_pos_vec_bufmut||alloc.vec.instBufMutVecU8"
    "mem_pos_clone||Commonware.RawBytes.Bytes.clone"
    "mem_pos_clone||Commonware.RawBytes.Bytes.fromVec"
    "mem_pos_uninit||Commonware.Raw.UninitSlice.fromRawPartsMut t5 t9.val.toNat"
    "mem_pos_uninit||(fun r => r.1) <$> Commonware.Raw.UninitSlice.ofMutSlice #[]"
    "mem_pos_uninit||Commonware.Raw.UninitSlice.index t20 0 t21.«end».val.toNat"
    "mem_pos_uninit||Commonware.Raw.UninitSlice.copyFromSlice t18 t23"
    "mem_pos_uninit_new||← Commonware.Raw.UninitSlice.ofMutSlice buf"
    "mem_pos_uninit_new||let buf : (Array U8) := v1"
    # The future holds the region: a drop of it there ends the borrow.
    "mem_pos_uninit_async||>>= fun _ => pure ())]) (Future.await __awaitee)"
    "mem_pos_uninit_async||let buf : (Array U8) := v1"
    "mem_pos_uninit_loop||let buf : (Array U8) := v1"
    "mem_pos_uninit_branch||let buf : (Array U8) := v2"
    "mem_neg_uninit_sub|mem_neg_uninit_sub.rs:4:13: .*not a whole &mut \[u8\] parameter or capture"
    "mem_neg_uninit_return|region of UninitSlice::new is returned"
    # A raw pointer made from the region holds it, and so does a value a callee may store it
    # in through a mutable reference (views.rs holds_region).
    "mem_pos_uninit_rawptr||Commonware.Raw.writeBytes<<let buf : (Array U8) := v"
    # A place that code reading a holder may store it in through a mutable path is a holder
    # (views.rs targets, linked), assigned before the region: refused. A path a parameter brings
    # in leaves the body.
    "mem_neg_uninit_out|mem_neg_uninit_out.rs:7:26: .*assigned from another source"
    "mem_neg_uninit_tuple|mem_neg_uninit_tuple.rs:7:26: .*assigned from another source"
    "mem_neg_uninit_fnptr|mem_neg_uninit_fnptr.rs:7:26: .*assigned from another source"
    "mem_neg_uninit_default|mem_neg_uninit_default.rs:18:17: .*assigned from another source"
    "mem_neg_uninit_entry|a mutable path that a parameter or a capture brings in"
    # A row of the memory model used as a value, and an impl of bytes that a callee's bound asks
    # for at a raw BytesMut: refused as a direct call is (raw_bytes.rs value_region).
    "mem_neg_raw_row_value|mem_neg_raw_row_value.rs:7:5: .*no row for BytesMut method capacity"
    "mem_neg_bytes_mut_binder|memory_cases::mem_neg_bytes_mut_binder::put needs impl bytes::buf::buf_mut::BufMut for bytes::bytes_mut::BytesMut, which has no row"
    "mem_neg_uninit_join|mem_neg_uninit_join.rs:5:49: .*assigned from another source"
    "mem_neg_uninit_index|index of a write-only region by std::ops::RangeToInclusive"
    # Drops from rustc at an await while the region is live: each cleanup
    # of the lender of the slice gets the bytes of the region, then the borrow ends, last. The
    # region is in the awaited future, or held across the await, or in a future that takes the
    # lent of f (its entries).
    "mem_pos_uninit_cancel||(lent.map fun lent_e => Commonware.Raw.UninitSlice.peek t8 >>= fun lent_x0 => lent_e lent_x0) ++ [(t"
    "mem_pos_uninit_cancel||>>= fun _ => pure ())]) (Future.await __awaitee)"
    "mem_pos_uninit_cancel_own||(lent.map fun lent_e => Commonware.Raw.UninitSlice.peek s_5_ >>= fun lent_x0 => lent_e lent_x0) ++ [(t"
    "mem_pos_uninit_cancel_lent||_v0 : U8 → M Unit := fun _ => (t"
    "mem_pos_uninit_cancel_lent||Commonware.Raw.UninitSlice.peek t"
    # A future that takes the lent of f is made, then a region, or another value of f, before its
    # await: the lent is built where the future is made and would miss it. Refused at the await.
    "mem_neg_uninit_cancel_made|mem_neg_uninit_cancel_made.rs:11:9: .*a statement other than a move of the future lies between where it is made and this await"
    "mem_neg_lent_made_assign|mem_neg_lent_made_assign.rs:17:9: .*a statement other than a move of the future lies between where it is made and this await"
    "mem_pos_claim_same||← pure (core.result.Result.Ok t2)"
    "mem_pos_claim_other||← pure (core.result.Result.Err t2)"
    "mem_neg_claim_generic|mem_neg_claim_generic.rs:6:5: .*OwnedBytes::claim of bytes::Bytes as T: the answer depends on a type parameter"
    "mem_pos_claim_override||memory_cases.mem_pos_claim_override.Mine.OwnedBytes.claim"
    "mem_pos_ticket_shared|"
    "mem_neg_ticket_shared_drop|a destructor Rust runs that the model would skip: a shared owner futures_util::future::future::shared::Shared"
    "mem_neg_ticket_source|is made from a future that is not a ticket"
    "mem_pos_shared_declared|"
    "mem_neg_chunk_mut_slice|chunk_mut at a value-backed BufMut: bytes::buf::buf_mut::BufMut::chunk_mut at &mut \[u8\]"
    # A method of a Commonware type of another crate whose private field has its name.
    "mem_pos_len_prime||← commonware_codec.field.Counted.len' t"
)
# True when the file holds the text, or, for a text A<<B, a line holding A before the first
# line holding B.
has_in_order() {
    case "$1" in
        *'<<'*)
            local a="${1%%<<*}" b="${1#*<<}" la lb
            la=$(grep -nF -- "$a" "$2" | head -1 | cut -d: -f1)
            lb=$(grep -nF -- "$b" "$2" | head -1 | cut -d: -f1)
            [ -n "$la" ] && [ -n "$lb" ] && [ "$la" -lt "$lb" ]
            ;;
        *) grep -qF -- "$1" "$2" ;;
    esac
}
for case in "${memory_cases[@]}"; do
    IFS='|' read -r name want has <<< "$case"
    printf '[memory_cases]\nroots = ["memory_cases::%s::f"]\nmemory = ["raw", "bytes"]\n' "$name" > "$tmp/targets.toml"
    # A case may add keys of its own, in memory/src/NAME.toml.
    [ -f "$here/memory/src/$name.toml" ] && cat "$here/memory/src/$name.toml" >> "$tmp/targets.toml"
    rm -rf "$tmp/out" "$tmp/mtables" && mkdir -p "$tmp/mtables"
    # A first run writes rustc's drop elaboration, which the extraction takes its drops from.
    (cd "$here/memory" \
        && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target/memory-cases" cargo "+$toolchain" clean --quiet -p memory_cases \
        && RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER="$driver" COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" \
            COMMONWARE_EXTRACT_MODELS="$here/models/Commonware/Std" COMMONWARE_DROPS2_WRITE="$tmp/mtables" \
            COMMONWARE_EXTRACT_OUT="$tmp/out" CARGO_TARGET_DIR="$target/memory-cases" \
            cargo "+$toolchain" check --offline --lib) > "$tmp/$name.tables.log" 2>&1
    (cd "$here/memory" \
        && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target/memory-cases" cargo "+$toolchain" clean --quiet -p memory_cases \
        && env COMMONWARE_DROPS2_GEN="$tmp/mtables" RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER="$driver" COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" \
            COMMONWARE_EXTRACT_MODELS="$here/models/Commonware/Std" \
            COMMONWARE_EXTRACT_OUT="$tmp/out" CARGO_TARGET_DIR="$target/memory-cases" \
            cargo "+$toolchain" check --offline --lib) > "$tmp/$name.log" 2>&1
    status=$?
    if [ -z "$want" ]; then
        if [ $status -ne 0 ]; then
            echo "FAIL $name: expected success"; grep 'error' "$tmp/$name.log" | head -3; failed=1
        elif [ -n "$has" ] && ! has_in_order "$has" "$tmp/out/memory_cases/Funs.lean"; then
            echo "FAIL $name: output lacks: $has"; failed=1
        else
            echo "ok   $name"
        fi
    elif [ $status -eq 0 ]; then
        echo "FAIL $name: accepted, expected: $want"; failed=1
    elif ! grep -q "commonware-extractor: .*$want" "$tmp/$name.log"; then
        echo "FAIL $name: wrong error, expected: $want"; grep 'commonware-extractor' "$tmp/$name.log" | head -3; failed=1
    else
        echo "ok   $name"
    fi
done
# Cases whose generated Lean is elaborated against the hand models of verification/lean. The
# four generated files of inputs/NAME.rs are joined after the imports of Stubs.lean, and
# lean/NAME.lean follows: statements about the generated definitions, which Lean proves. want
# is a text Lean's output must contain, empty when the file must elaborate. LAKE names the
# lake command.
lean_cases=(
    # An impl of DerefMut, whose class takes the instance of Deref in its header: the head names
    # the instance of the Deref impl, which is emitted first (assemble.rs dependent_head).
    "lean_deref_mut_head|"
    "lean_overlap_local_binder|"
    "lean_overlap_bound|"
    # Instances whose Lean heads meet: each call passes the instance of the impl rustc chose by
    # name, also where a binder of the definition has the same Lean goal.
    "lean_overlap_hand_erased|"
    "lean_overlap_hand_ref|"
    "lean_local_binder_hand|"
    "lean_fut_unpolled|"
    "lean_fut_drop_order|"
    "lean_wired_drop_order|"
    "lean_drop_explicit|"
    "lean_drop_no_fallback|failed to synthesize"
    "lean_clone_ref|"
    "lean_destruct_ref|"
    "lean_ref_into_iter|"
    "lean_iter_ref_drop|"
    "lean_filter_ref_item|"
    "lean_iter_borrow_drop|"
    "lean_strict_named|"
    "lean_named_from_u32|"
    "lean_size_binder|"
    "lean_strict_index|"
    # A restriction that only elaboration enforces: a local Iterator that overrides a provided
    # method the hand class has no field for.
    "lean_size_bound|"
    "lean_neg_iter_fold|fold. is not a field of structure"
    "lean_drop_ref_field|"
    # A future dropped while a callee it lent a value by &mut waits: the logs of the Rust
    # program, with the callee's drops first and the lent value as the callee left it.
    "lean_lent_keep|"
    "lean_lent_take|"
    "lean_lent_replace|"
    "lean_lent_relend|"
    "arc_lent_arc|"
    # A slice cursor that is a local: it took over the whole parameter by a move (the binding of
    # an async fn parameter, let mut rest = buf). The bytes the Rust program writes, and its result.
    "lean_cursor_async|"
    "lean_cursor_local|"
    # A formatter over a local writer: the writer gets the Cell instance the model asks for.
    "lean_write_fmt_local|"
    # Provided methods: one impl replaces them, the other's instance sets the fields from the
    # generated default bodies. The values of the Rust program.
    "lean_provided_default|"
    "lean_default_super|"
    # Stored futures: an await, a drop before the first poll, a poll then a drop.
    "lean_dyn_local|"
    # Derived Debug: the texts of format!("{:?}") in the Rust program.
    "lean_debug_derive|"
    # A fmt on a formatter with #: write! formats its argument with default options, and
    # Display of an integer writes the empty prefix first. The writes of the Rust program.
    "lean_fmt_alt|"
    # fold drops the iterator it ends with: the drops of the Rust program.
    "lean_fold_drop|"
    # unwrap and expect run the Debug of the value, then drop it: the counts of the Rust program.
    "lean_unwrap_debug|"
    # unwrap and expect of the error types of core bind their hand Debug models: a panic.
    "lean_std_err_debug|"
    # A callee that puts its arguments into its result in another order: each place is read
    # back from the field of its own type (a Vec<u8> and a Vec<u64>).
    "lean_wrapped_reorder|"
    # Vec::drain: the values a Drain yields, the vector it leaves, a panic past the end, and the
    # drops of the removed elements it did not yield.
    "lean_vec_drain|"
    # A root's callable with state: the state threads through the calls of a helper's variant
    # 'lend and of BTreeMap::retain, and its destructor runs once (fnstate.rs).
    "lean_fnmut_root|"
    # A function that calls itself: its values, a panic of a nested call and the cut at the
    # fuel (Core/Fix.lean).
    "lean_fix_direct|"
    "lean_fix_mut|"
    # Attacks on the fixed point, each with the values Rust computes: a recursion that never
    # returns (div at every fuel), a function item of the function given to a model and a call
    # inside a loop, and two mutable arguments swapped at each nested call. The function of a
    # fixed point kept in data (a Debug impl that formats its own type) fails at the theorem
    # that its body is monotone.
    "lean_fix_spin|"
    "lean_fix_item|"
    "lean_fix_turn|"
    "lean_fix_debug|body_mono"
    # The function item of a model that reaches a callable through a field, a reference, a
    # returned struct or an impl parameter, with closures that own nothing to drop: the value of
    # the Rust run.
    "lean_closure_item_shapes|"
    # Inline const blocks: each is extracted from its own body over the generics of the item
    # around it and runs at its use (a branch on an associated constant, a value, a block in a
    # closure, a const parameter, a data type, a unit block, a block that panics at an instance
    # Rust rejects, a Vec per use, an impl method, an async fn, a loop, a block in a block).
    "lean_inline_const|"
    "lean_inline_const2|"
    # The shape of journal::decode_sync without its thread-local scratch: a branch on a block over
    # an associated constant, a window of a stack array given to a closure with a &mut input that
    # calls a callable parameter with a &mut input.
    "lean_decode_shape|"
    # A block over Self in a provided method that no impl replaces: a function over any instance.
    "lean_inline_const_any|"
    # The hidden result type of a trait method declared with impl Trait is a field of the class:
    # a forwarding impl (the shape of Arc<B> as Blob) called at a concrete type, two hidden types
    # in one signature and one that borrows self, a provided method kept by one impl and replaced
    # by another.
    "lean_rpitit|"
    "lean_rpitit_two|"
    "lean_rpitit_default|"
    # Size binders of a closure, an async fn body and an async block, bound by their maker.
    "lean_size_async|"
    # Thread locals, each value or panic equal to a native Rust run: a destructor that reads the
    # key (and one that writes it while a with holds a borrow), a with inside a with of the same key
    # (and one under a held borrow), two keys of one type, a key read across an await.
    "lean_tl_dtor|"
    "lean_tl_dtor_held|"
    "lean_tl_reenter|"
    "lean_tl_reenter_held|"
    "lean_tl_two|"
    "lean_tl_await|"
    # A RefCell that is no thread local: a RefMut writes at its drop, and a temporary Ref holds
    # the cell to the end of its statement.
    "lean_refcell_local|"
    "lean_refcell_temp|"
    # Function pointers (fnptr.rs), each value equal to the Rust run of tests/droplogs: a struct
    # field, a table, a closure and a function item joined by an if, functions of core and a
    # generic function at one instance, a pointer that only an ungenerated body makes.
    "lean_fnptr_field|"
    "lean_fnptr_table|"
    "lean_fnptr_closure|"
    "lean_fnptr_core|"
    "lean_fnptr_unseen|"
    # Pointers whose type takes the struct that holds them: the code type names no other type,
    # so the types have no cycle.
    "lean_fnptr_cycle|"
    # A struct that carries a mutable reference out of a call, taken apart at once.
    "lean_carrier_struct|"
    # A std HashMap through its entries, whose model functions lends give the map back at the type
    # the generated code states, and remove.
    "lean_hashmap_entry|"
)
lean_dir="$here/../../lean"
for case in "${lean_cases[@]}"; do
    IFS='|' read -r name want <<< "$case"
    write_config "$name"
    if ! extract_case "$name" "$lean_dir/Commonware/Std"; then
        echo "FAIL $name: extraction failed"; grep 'error' "$tmp/$name.log" | head -3; failed=1; continue
    fi
    out="$tmp/out/$name"
    {
        grep '^import ' "$out/Stubs.lean"
        joined_parts "$out"
        cat "$here/lean/$name.lean"
    } > "$tmp/$name.lean"
    # The DerefMut case also keeps the lines that hide each instance, as in the build.
    if [ "$name" = lean_deref_mut_head ]; then
        {
            grep '^import ' "$out/Stubs.lean"
            for part in Stubs Types Decls Funs; do
                grep -v -E '^(import |extracted_no_search|extracted_end$)' "$out/$part.lean"
            done
            cat "$here/lean/$name.lean"
        } > "$tmp/${name}_hidden.lean"
    fi
    (cd "$lean_dir" && ${LAKE:-lake} env lean "$tmp/$name.lean") > "$tmp/$name.lean.log" 2>&1
    status=$?
    if [ -z "$want" ] && [ $status -ne 0 ]; then
        echo "FAIL $name: Lean rejects the generated file"; grep -E 'error' "$tmp/$name.lean.log" | head -3 | cut -c1-300; failed=1
    elif [ -n "$want" ] && [ $status -eq 0 ]; then
        echo "FAIL $name: Lean accepts the generated file, expected: $want"; failed=1
    elif [ -n "$want" ] && ! grep -q -- "$want" "$tmp/$name.lean.log"; then
        echo "FAIL $name: wrong Lean error, expected: $want"; grep -E 'error' "$tmp/$name.lean.log" | head -3 | cut -c1-300; failed=1
    else
        echo "ok   $name"
    fi
done
# The instance of DerefMut elaborates while every instance before it is hidden, as the guard
# hides them in a generated file: its head and body name the instance of Deref.
if [ -f "$tmp/lean_deref_mut_head_hidden.lean" ]; then
    if (cd "$lean_dir" && ${LAKE:-lake} env lean "$tmp/lean_deref_mut_head_hidden.lean") > "$tmp/lean_deref_mut_head_hidden.log" 2>&1; then
        echo "ok   lean_deref_mut_head_hidden"
    else
        echo "FAIL lean_deref_mut_head_hidden: Lean rejects the generated file whose instances are hidden"
        grep -E 'error' "$tmp/lean_deref_mut_head_hidden.log" | head -3 | cut -c1-300; failed=1
    fi
fi
# The block of pick evaluated at Small for every instance, as a constant computed once would be:
# pick at Big gives 1, and the case refuses it.
if [ -f "$tmp/lean_inline_const.lean" ]; then
    once="$tmp/lean_inline_const_once.lean"
    sed 's/lean_inline_const.pick.const_0 (T := T)/lean_inline_const.pick.const_0 (T := lean_inline_const.Small)/' \
        "$tmp/lean_inline_const.lean" > "$once"
    if ! grep -q 'pick.const_0 (T := lean_inline_const.Small)' "$once"; then
        echo "FAIL lean_inline_const_once: the edit changes nothing"; failed=1
    elif (cd "$lean_dir" && ${LAKE:-lake} env lean "$once") > "$once.log" 2>&1; then
        echo "FAIL lean_inline_const_once: a block evaluated at one instance passes"; failed=1
    else
        echo "ok   lean_inline_const_once (a block evaluated at one instance fails)"
    fi
fi
# The forward of Wrap passing a fixed count to the inner call through the class field instead of
# n + 1: Base iterates 0..3, f changes, and the case refuses it.
if [ -f "$tmp/lean_rpitit.lean" ]; then
    fixed="$tmp/lean_rpitit_fixed.lean"
    sed 's/lean_rpitit.Src.items (Self := S) t3 t4/lean_rpitit.Src.items (Self := S) t3 (3 : U64)/' \
        "$tmp/lean_rpitit.lean" > "$fixed"
    if ! grep -q 'lean_rpitit.Src.items (Self := S) t3 (3 : U64)' "$fixed"; then
        echo "FAIL lean_rpitit_fixed: the edit changes nothing"; failed=1
    elif (cd "$lean_dir" && ${LAKE:-lake} env lean "$fixed") > "$fixed.log" 2>&1; then
        echo "FAIL lean_rpitit_fixed: a forward that drops its argument passes"; failed=1
    else
        echo "ok   lean_rpitit_fixed (a forward that drops its argument fails)"
    fi
fi
# Cases whose generated Lean is elaborated under the guard (Core/ExtractedGuard.lean), as the build
# of verification/lean does: an instance of a Rust class that the generated code does not name
# fails. The four generated files are joined with their first guard lines and the lines that hide
# their own instances kept. name | text Funs.lean must contain (empty: none).
guarded_cases=(
    # Extend::extend of a filtered iterator: the destructor of the argument, which the model drops
    # through the instance of IntoItems that Lean's search picks (stubs.rs open_destructs).
    "guard_extend_filter|"
    # Vec::clear drops the elements and Option::unwrap_or the default: each model takes the
    # destructor of T as a binder, so a generic caller takes it too, also under a Copy bound.
    "pos_model_drop|{T : Type} [core.marker.Destruct T]"
    "pos_model_drop_copy|[core.marker.Destruct T]"
    # Option::map_or drops the default when the option holds a value: its model takes the
    # destructor of U. At &[u8], which has no drop glue and which Lean writes as Array U8, the
    # call binds Destruct.none, not the destructor of the array.
    "pos_strict_silent|core.marker.Destruct.none"
    # Derived Debug names every instance it formats a field with. A boxed trait object formats
    # through the uninterpreted instance made with the trait object's type (builtin.rs).
    "lean_debug_derive|core.fmt.Debug.Dyn.ofRef (T := U16)"
    "pos_debug_dyn_error|(letI : core.fmt.Debug core.error.Error.Dyn := core.error.Error.Dyn.instDebug;"
    # The entries of a std HashMap under the guard: the destructor of the key that
    # OccupiedEntry::remove drops is named at the call of its variant 'lend.
    "lean_hashmap_entry|(letI : core.marker.Destruct U64 := instDestructU64; std.collections.hash.map.OccupiedEntry.remove'lend"
)
for case in "${guarded_cases[@]}"; do
    IFS='|' read -r name has <<< "$case"
    write_config "$name"
    if ! extract_case "$name" "$lean_dir/Commonware/Std"; then
        echo "FAIL $name: extraction failed"; grep 'error' "$tmp/$name.log" | head -3; failed=1; continue
    fi
    out="$tmp/out/$name"
    {
        grep -h '^import ' "$out/Stubs.lean"
        grep -h -m1 -E '^erase_fallback_destructor$' "$out/Funs.lean"
        grep -h -m1 '^extracted_no_search' "$out/Funs.lean"
        for part in Stubs Types Decls Funs; do
            grep -v -E '^(import |extracted_no_search|extracted_end$|erase_fallback_destructor$)' "$out/$part.lean"
        done
    } > "$tmp/$name.lean"
    if [ -n "$has" ] && ! grep -qF -- "$has" "$out/Funs.lean"; then
        echo "FAIL $name: Funs.lean lacks: $has"; failed=1
    elif (cd "$lean_dir" && ${LAKE:-lake} env lean "$tmp/$name.lean") > "$tmp/$name.lean.log" 2>&1; then
        echo "ok   $name"
    else
        echo "FAIL $name: Lean rejects the generated file under the guard"; grep -E 'error' "$tmp/$name.lean.log" | head -3 | cut -c1-300; failed=1
    fi
done
# Futures with a hand-written poll (poll.rs). They need futures and pin-project, so they are
# modules of a crate that cargo builds, extracted against the hand models of verification/lean.
# A case with lean/futures_NAME.lean is elaborated with it: statements about the generated
# definitions whose values cargo test of the same crate checks in Rust (futures/src/lib.rs).
futures_cases=(
    "pos_poll_rule||Commonware.Future.ofPoll (letI : core.marker.Destruct futures_cases.pos_poll_rule.Tag := futures_cases.pos_poll_rule.Tag.instDestruct; core.mem.drop_glue) futures_cases.pos_poll_rule.Tag.Future.poll __awaitee"
    "pos_poll_drop||M.withDrops [(letI : core.marker.Destruct futures_cases.common.Noisy := futures_cases.common.Noisy.instDestruct; core.mem.drop_glue) first] (Commonware.Future.ofPoll"
    "pos_pin_project||(Future.branchPoll self.future) fun (p1, "
    "pos_impl_future_ret||pure (Commonware.Future.ofPoll (letI : core.marker.Destruct futures_cases.common.Now := futures_cases.common.Now.instDestruct; core.mem.drop_glue) futures_cases.common.Now.Future.poll ret)"
    "pos_unordered_len|"
    "neg_unordered_push|FuturesUnordered::push gets a futures_util::stream::futures_unordered::FuturesUnordered by shared reference"
    "pos_unordered_poll|"
    # A set whose future's generated poll panics drops that future at once and hands back the
    # rest (tests/lean/futures_pos_unordered_handback.lean states the log that cargo test checks).
    # A future with a generated poll and a destructor that would reach a callee as a computation,
    # and one hidden behind impl Future that a join would hold, drop it inside its poll at a panic:
    # refused (poll.rs embed_items, hidden_uses).
    "pos_unordered_handback||futures_cases.pos_unordered_handback.First.Future.poll"
    "pos_unordered_second||futures_cases.pos_unordered_second.First.Future.poll"
    "pos_unordered_ready||futures_cases.pos_unordered_ready.First.Future.poll"
    "pos_unordered_clear||futures_util.stream.futures_unordered.FuturesUnordered.clear_out"
    "pos_unordered_cancel||futures_cases.pos_unordered_cancel.First.Future.poll"
    "neg_embed_drops|a future with a generated poll whose drop runs code: they would reach the callee as the computations that poll them"
    "neg_join_hidden|hides neg_join_hidden::Held.*, a future that is a data type whose drop runs code, and this statement uses it other than by an await"
    "neg_hidden_field|hides neg_hidden_field::Held.*, a future that is a data type whose drop runs code, and this statement uses it other than by an await"
    "neg_hidden_generic|hides neg_hidden_generic::Held.*, a future that is a data type whose drop runs code, and this statement uses it other than by an await"
    "neg_hidden_vec|hides neg_hidden_vec::Held.*, a future that is a data type whose drop runs code, and this statement uses it other than by an await"
    "neg_poll_waker|the task context of a poll is passed other than to another poll"
    "neg_poll_waker_clone|the task context of a poll is passed other than to another poll"
    "neg_poll_waker_store|the task context of a poll is passed other than to another poll"
    "neg_poll_will_wake|the task context of a poll is used other than by passing it to another poll"
    "neg_poll_cx_helper|the task context of a poll is"
    "neg_poll_lost_wake|returns Pending that is not the Pending of an inner poll given its task context"
    "neg_poll_ready_then_pending|returns Pending that is not the Pending of an inner poll given its task context"
    "neg_poll_drop_after_pending|returns Pending that is not the Pending of an inner poll given its task context"
    "neg_poll_helper_pending|returns a Poll that is neither the result of an inner poll given its task context nor a literal"
    "pos_poll_pending||futures_cases.pos_poll_pending.First.Future.poll"
    "pos_poll_hung_once||futures_cases.pos_poll_hung_once.HungOnce.Future.poll"
    "pos_sleep_nested||futures_cases.pos_sleep_nested.g"
    "pos_sleep_join||futures_cases.pos_sleep_join.HungOnce.Future.poll"
    "pos_embed_items||Commonware.Std.Awaits.mk"
    "neg_embed_vec|inside the parameter type"
    # Stored futures (dyn_futures) under the lock main uses: a box in a lock awaited later, a
    # stage shared by two joined awaiters, a cache of in-flight fetches with one awaiter
    # cancelled. tests/lean/futures_pos_dyn_*.lean state the logs that cargo test checks.
    "pos_dyn_lock||(Commonware.DynFut.mk \"futures_cases.pos_dyn_lock.store.closure_0\""
    "pos_dyn_shared||Commonware.DynFut.await"
    "pos_dyn_cache||instance futures_cases.dynTable_0 : Commonware.DynTable U64 where"
    "neg_dyn_boxed_poll|a future that is not an async block"
    "neg_dyn_boxed_unselected|a FutureExt::boxed to dyn Future in a function that the targets key dyn_futures does not select"
    # A future that is a data type where generated code needs a computation (exact.rs
    # data_future_poll, data_future_to_model).
    "neg_data_future_race|a future that is a data type, fills the type parameter A of the generated poll of"
    "neg_data_future_race2|a future that is a data type, fills the type parameter A of the generated poll of"
    "neg_data_future_join|a future that is a data type, is given to .*join as its future"
    "neg_dyn_lock_drop|Mutex::<R, T>::new owns a value of T, here .*whose drop runs code, and its hand model lock_api.mutex.Mutex.new takes no destructor of T"
)
(cd "$here/futures" && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target/futures-cases" cargo "+$toolchain" test --quiet --offline) > "$tmp/futures-rust.log" 2>&1 \
    && echo "ok   futures_cases: cargo test" || { echo "FAIL futures_cases: cargo test"; grep -E 'panicked|error' "$tmp/futures-rust.log" | head -3; failed=1; }
for case in "${futures_cases[@]}"; do
    IFS='|' read -r name want has <<< "$case"
    printf '[futures_cases]\nroots = ["futures_cases::%s::f"%s]\ncells = ["core::sync::atomic::* | test"]\n' "$name" "$(cat "$here/futures/src/$name.roots" 2>/dev/null)" > "$tmp/targets.toml"
    # A case may add keys of its own, in futures/src/NAME.toml. A key it gives replaces the one above.
    if [ -f "$here/futures/src/$name.toml" ]; then
        keys="$(sed -n 's/^\([a-z_]*\) = .*/\1/p' "$here/futures/src/$name.toml" | paste -sd'|')"
        [ -n "$keys" ] && grep -vE "^($keys) = " "$tmp/targets.toml" > "$tmp/own.toml" && mv "$tmp/own.toml" "$tmp/targets.toml"
        cat "$here/futures/src/$name.toml" >> "$tmp/targets.toml"
    fi
    rm -rf "$tmp/out" "$tmp/ftables" && mkdir -p "$tmp/ftables"
    # A first run writes rustc's drop elaboration, which the extraction takes its drops from.
    (cd "$here/futures" \
        && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target/futures-cases" cargo "+$toolchain" clean --quiet -p futures_cases \
        && RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER="$driver" COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" \
            COMMONWARE_EXTRACT_MODELS="$lean_dir/Commonware/Std" COMMONWARE_EXTRACT_OUT="$tmp/out" \
            COMMONWARE_DROPS2_WRITE="$tmp/ftables" \
            CARGO_TARGET_DIR="$target/futures-cases" cargo "+$toolchain" check --lib --offline) > "$tmp/$name.tables.log" 2>&1
    (cd "$here/futures" \
        && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target/futures-cases" cargo "+$toolchain" clean --quiet -p futures_cases \
        && RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER="$driver" COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" \
            COMMONWARE_EXTRACT_MODELS="$lean_dir/Commonware/Std" COMMONWARE_EXTRACT_OUT="$tmp/out" \
            COMMONWARE_DROPS2_GEN="$tmp/ftables" \
            CARGO_TARGET_DIR="$target/futures-cases" cargo "+$toolchain" check --lib --offline) > "$tmp/$name.log" 2>&1
    status=$?
    out="$tmp/out/futures_cases"
    if [ -n "$want" ]; then
        if [ $status -eq 0 ]; then
            echo "FAIL $name: accepted, expected: $want"; failed=1
        elif ! grep -q "commonware-extractor: .*$want" "$tmp/$name.log"; then
            echo "FAIL $name: wrong error, expected: $want"; grep 'commonware-extractor' "$tmp/$name.log" | head -3; failed=1
        else
            echo "ok   $name"
        fi
        continue
    fi
    if [ $status -ne 0 ]; then
        echo "FAIL $name: expected success"; grep 'error' "$tmp/$name.log" | head -3; failed=1; continue
    elif [ -n "$has" ] && ! grep -qF -- "$has" "$out/Funs.lean"; then
        echo "FAIL $name: output lacks: $has"; failed=1; continue
    fi
    if [ -f "$here/lean/futures_$name.lean" ]; then
        {
            grep '^import ' "$out/Stubs.lean"
            joined_parts "$out"
            cat "$here/lean/futures_$name.lean"
        } > "$tmp/futures_$name.lean"
        if ! (cd "$lean_dir" && ${LAKE:-lake} env lean "$tmp/futures_$name.lean") > "$tmp/futures_$name.lean.log" 2>&1; then
            echo "FAIL $name: Lean rejects the generated file or its check"; grep -E 'error' "$tmp/futures_$name.lean.log" | head -3 | cut -c1-300; failed=1; continue
        fi
    fi
    echo "ok   $name"
done
# Drops from rustc (src/drops_gen.rs): a first run writes rustc's drop elaboration of the input
# (COMMONWARE_DROPS2_WRITE), and the extraction takes every drop and every await cleanup from it
# (COMMONWARE_DROPS2_GEN). The generated Lean with lean/NAME.lean states the logs of the Rust
# program, its future polled once and dropped or run to its end, which Lean evaluates.
# rd_relend_map, rd_relend_slice and rd_cursor lend a value that the lender reaches through a
# write-back that runs code (a map entry, a sub-slice, a slice re-pointed into itself). rd_opaque
# lends to a function whose body is not generated: its declaration takes lent. rd_wb_quiet lends a
# quiet field of a value with a Drop impl of its own through get_mut.
drops_run() {
    local name="$1" var="$2" dir="$3"
    (cd "$here/inputs" && env COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" COMMONWARE_EXTRACT_OUT="$tmp/out" \
        COMMONWARE_EXTRACT_MODELS="$here/models/Commonware/Std" "$var=$dir" \
        "$driver" --edition 2021 --crate-type lib --crate-name "$name" -C overflow-checks=on -C debug-assertions=on \
        --emit=metadata --out-dir "$tmp" "$here/inputs/$name.rs") > "$tmp/$name.drops.log" 2>&1
}
gen_run() {
    local name="$1" tables="$2"
    rm -rf "$tmp/out"
    (cd "$here/inputs" && COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" COMMONWARE_EXTRACT_OUT="$tmp/out" \
        COMMONWARE_EXTRACT_MODELS="$lean_dir/Commonware/Std" COMMONWARE_DROPS2_GEN="$tables" \
        "$driver" --edition 2021 --crate-type lib --crate-name "$name" -C overflow-checks=on -C debug-assertions=on \
        --emit=metadata --out-dir "$tmp" "$here/inputs/$name.rs") > "$tmp/$name.gen.log" 2>&1
}
gen_lean() {
    local name="$1" out="$tmp/out/$1"
    {
        grep '^import ' "$out/Stubs.lean"
        joined_parts "$out"
        cat "$here/lean/$name.lean"
    } > "$tmp/$name.lean"
    (cd "$lean_dir" && ${LAKE:-lake} env lean "$tmp/$name.lean") > "$tmp/$name.lean.log" 2>&1
}
# rdx_* are the drop-log cases that tests/droplogs runs in Rust: drops at the end of a scope,
# of a cancelled future, under flags, of parts, and while a panic unwinds (rdx_uw_*, rdx_unwind):
# the unwind edge of a call, an assert, a drop and an await, through frames and loops, of a
# future that a lender lent its drops (rdx_uw_lent), of a function that takes its caller's drops
# as lent because it changes what it borrows by &mut (rdx_uw_mut, rdx_uw_sync, rdx_uw_lentsync),
# of a drop whose cleanup block moves a new value into a borrowed place (rdx_uw_refill; through
# an index: rdx_uw_index), of
# Iterator::next and next_back, whose class fields take the caller's drops (rdx_uw_iter: Map,
# Take, Filter, Chain, a generic caller of a local impl; rdx_uw_iter2: a for loop, Rev, next_back,
# a local iterator over a local one), and of an await whose generated poll panics after it
# wrote its state, which the poll hands back so that the awaiting frame drops it as the poll left
# it (rdx_uw_rawpoll, rdx_handback: a field moved out, a field replaced, an inner poll that
# panics, a slot of a vector filled. rdx_hb_inner: inner polls that panic, through two levels,
# after a write, after a ready poll, in a box, and at a later poll. rdx_hb_refill: drops and
# replaces whose old value panics, in a nested part, an Option, a second write, an inner poll,
# and with a local that drops after the refill. rdx_hb_attack: a write, then a panic in the drop
# of a temporary, in a function that reads the state by shared reference, at an assert, an
# overflow check, or in Option::unwrap. rdx_hb_view_write: a write through a view of the state,
# then a panic). rdx_fix_drops: a function that calls itself, with a drop between two
# nested calls, a panic at a depth, and a value moved into each nested call. The drop glue of a
# struct, a tuple struct, an enum, a struct of structs and a Drop impl drops each part with a call
# of its own, so the parts after one that panics still drop (rdx_glue). A callable whose call
# panics runs the drops its caller lends it on its state as the call left it (rdx_uw_fnst: a
# closure that pushes into the vector it borrows, one that takes a value out, one with a guard
# of its own, one called once, nested closures, and callables of a caller that is not extracted).
# The shapes of the paged buffer that take their caller's drops as lent (rdx_uw_paged): a check
# before the write, a write in two frames, a write then an assert, and an out-parameter that
# receives values before a panic. A Drop impl whose drop method changes a field it drops after
# it takes the drops of the fields as lent, so the fields drop as the method left them where it
# panics and after it returns (rdx_uw_paged_drop: a write in a callee, then a panic.
# rdx_uw_dropwrite: a write, then a return, a part taken out, the second part in a callee, a
# method of the whole value, an old part that panics when it drops, such a value inside another
# one, a generic value). Without that lent it is refused (neg_unwind).
# A panic whose message formats a value runs its Debug or Display before the unwind (rdx_msg).
# Every case runs with its unwind edges.
gen_cases=(rd_l1 rd_l3 rd_l4 rd_l5 rd_l6 rd_l7 rd_l8 rd_flagloop rd_partial rd_closure rd_boxmove rd_enum
    rd_relend_map rd_relend_slice rd_cursor rd_opaque rd_wb_quiet
    lean_lent_keep lean_lent_take lean_lent_replace lean_lent_relend arc_lent_arc
    rdx_cancel_nested rdx_unwind rdx_partial_tuple rdx_loop_flag rdx_async_block rdx_shadow rdx_temps
    rdx_replace rdx_early rdx_uw_call rdx_uw_flag rdx_uw_frames rdx_uw_async
    rdx_uw_assert rdx_uw_part rdx_uw_loop rdx_uw_lent rdx_uw_mut rdx_uw_sync rdx_uw_lentsync
    rdx_uw_refill rdx_uw_index rdx_uw_iter rdx_uw_iter2 rdx_uw_rawpoll rdx_handback rdx_hb_inner rdx_hb_refill
    rdx_hb_attack rdx_hb_view_write rdx_fix_drops rdx_glue rdx_uw_fnst rdx_uw_paged rdx_uw_paged_drop
    rdx_uw_dropwrite rdx_msg)
# A panic that starts while std formats a panic message aborts the process before any cleanup,
# of the frames inside the formatting and around it (rdx_uw_hook, rdx_uw_hook2). droplogs runs
# each such case in a child process.
gen_cases+=(rdx_uw_hook rdx_uw_hook2)
# A closure without state given to a root whose callable has state is an FnSt over the state ()
# that runs the drops it is lent where it panics (rdx_uw_offn: no capture, a shared borrow of the
# caller's vector, a panic while it borrows the caller's guard, state in a cell of the caller, two
# arguments).
gen_cases+=(rdx_uw_offn)
# The shapes of the paged writer's own bodies (rdx_uw_writer): a sync that owns the writer and
# awaits a flush that borrows it, the flush failing before or after it drains the tip into a
# local, a seal that fails while it holds a handle, and an open that fails at its arithmetic while
# it holds the blob handle.
gen_cases+=(rdx_uw_writer)
# The shapes of Metadata's own bodies (rdx_uw_meta): a put whose clone of the key or whose cursor
# step fails while it owns its key, its value or the previous entry, and a remove and a
# constructor that fail at a checked step while they own the removed entry or the blob handle.
gen_cases+=(rdx_uw_meta)
# The future of a trait method declared with impl Future, awaited at a type parameter, owes what
# the future of every impl of the method owes once its poll panicked (drops_gen.rs
# rpitit_owes_nothing). rdx_uw_rpit: an async fn, an async block, two forwards, a provided method,
# and a provided method that awaits at Self, each a coroutine. Refused (neg_unwind): an impl that
# hides a data type whose drop runs code (rdx_uw_rpit_data), names one in its signature
# (rdx_uw_rpit_named) or returns a trait object (rdx_uw_rpit_dyn), also where unwind_edges selects
# no body (the type of the future, types.rs). tests/droplogs refused_logs runs each in Rust.
gen_cases+=(rdx_uw_rpit)
# A function that asserts on the Arc and the Option it takes by value, the shape of
# PageReader::new: a failed assertion drops the Option, then the Arc, before the panic leaves
# it, and the drop of the last Arc runs its content's destructor there (rdx_uw_args). A value
# under a drop flag that a call moves is not dropped by the unwind edge of that call: rustc
# clears its flag before the call (drops_table.rs). h, h2, h4, h5: a clone or a made value held
# across a call that can panic, then moved into the call that panics. h3: a named clone, which a
# statement moves into the operand of the call.
gen_cases+=(rdx_uw_args)
# A callable parameter of a lent giver takes the drops of the edge of its call as lent over its
# &mut arguments, last, and the closure its caller hands there runs them at its own unwind edges
# on the arguments as it left them (fnstate.rs arg_lent, rdx_uw_argl: a write then a panic, a
# panic before any write, a write and a return, a closure that owns a guard, a lent giver that
# hands its callable on, two &mut arguments, and a callable called twice).
gen_cases+=(rdx_uw_argl)
# Five more shapes of a temporary under a drop flag that a call moves (rdx_uw_term): the
# closure that call_once moves (f), a clone moved into the call whose future is awaited
# (f_await), a method through a shared reference (f_ref), a value moved on one branch only
# (f_cond), and a value moved in each turn of a loop and made again by a call (f_loop).
gen_cases+=(rdx_uw_term)
# Arc<[T]>::from of a slice whose elements are not Copy, at a counted Arc: each element cloned in
# order, and the clones made so far dropped in order when a clone panics (rdx_arc_slice:
# Std/VecClone.lean instFromArcSliceClone, the row of NAMED).
gen_cases+=(rdx_arc_slice)
# The drop of a Vec, an array and a VecDeque whose elements' drops log and panic: each element
# drops with a call of its own, so after a panic the later ones still drop, and a second panic
# aborts (rdx_slice_drop: two elements, a deque, a Vec of Vecs, a Vec in a struct;
# Std/CoreData.lean instDestructArray, Std/Deque.lean, Std.dropSlice).
gen_cases+=(rdx_slice_drop)
# Values that a std function makes by code of its caller and holds when that code panics: the
# clones that <[T]>::to_vec made before a clone panics, and the elements that
# core::array::from_fn made before its closure panics, drop first to last while the panic
# unwinds (rdx_built: Std/WriteBack.lean to_vec, Std/CoreArray.lean from_fn'lend).
gen_cases+=(rdx_built)
# The drop of a callable value (Std/FnState.lean Callable, fnstate.rs callable_ty): a callable
# type parameter and a closure that owns a value whose drop runs code carry their drop. Rust's
# FnOnce shim for a callable whose call borrows it (rdx_cl_shim: after a call by reference, on
# unwind, and a callable of the caller handed on), two values of one closure type at one type
# parameter (rdx_cl_twovals), a returned closure (rdx_cl_ret), a closure in a field of a generic
# struct and in an Option (rdx_cl_hold), and a callable dropped uncalled, called, Copy, called
# twice, and given by a caller that is not extracted (rdx_cl_uncalled). Refused: a boxed closure
# that owns such a value (neg_unwind, neg_cl_box).
gen_cases+=(rdx_cl_shim rdx_cl_twovals rdx_cl_ret rdx_cl_hold rdx_cl_uncalled)
# Callables that own nothing whose drop runs code, where a generic signature holds a callable
# type parameter as a plain function (discards.rs held_callables): inside a struct, from a
# caller's own parameter, at a model that drops it, dropped uncalled, in a result, in the bound
# of another parameter, and in the self type of a method.
gen_cases+=(rdx_cl_nested)
# A drop and replace of a part of a local whose old value panics when it drops: the new value
# lands in the part, and the drop of the local on the chain sees it (drops_gen.rs local_refills,
# rdx_uw_refill_part: a guard that reads the part, the shape of utils Cached::take).
gen_cases+=(rdx_uw_refill_part)
# The same with the other part of the local moved out, so that the leaf drops the refilled part
# alone (rdx_uw_refill_moved).
gen_cases+=(rdx_uw_refill_moved)
# A drop and replace through a reference whose old value panics when it drops: Rust moves the new
# value in through the reference, then drops the owner with it. The leaf drops a holder, the owner
# with the new part, which the write-back of each reference that a call returned gives
# (drops_gen.rs refill_target, refill_value): a part behind a RefMut, a reference to a local, an
# element of a local vector and of a vector field through IndexMut, Option::as_mut, an element of
# the vector behind a RefMut, a guard in a field of a local struct, two replaces through one
# guard, a reference to a part of a local, two guards of two cells, a reference that lives across
# a call that may panic, a guard of a cell inside the value behind another guard, a guard that a
# closure takes, writes before the replace, a replace in a loop, two reborrows, and a callee that
# takes its caller's drops as lent and replaces the part behind the guard it borrows (the holder
# of refill_holders). lean/NAME.lean states what each cell holds after the run of the Rust program
# (tests/droplogs).
# The shape of utils thread_local.rs Cached::take (rdx_cl_take): a guard whose drop puts the value
# back into a RefCell of a thread_local! key through LocalKey::with, and a type parameter kept in
# a cell (the binder Commonware.Cell T).
gen_cases+=(rdx_cl_take)
gen_cases+=(rdx_rr_refmut rdx_rr_local rdx_rr_vec_index rdx_rr_struct_vec rdx_rr_as_mut rdx_rr_guard_vec
    rdx_rr_holder rdx_rr_two_writes rdx_rr_part_ref rdx_rr_two_guards rdx_rr_live rdx_rr_live_local
    rdx_rr_nested rdx_rr_closure_in rdx_rr_writes_first rdx_rr_loop rdx_rr_reborrows rdx_rr_lent)
# The same through a reference whose target control flow picks, assigned on more than one path:
# two branches, the arms of a match, a loop that binds it again, a reborrow on one branch and a
# move on the other, a part of a local, a part of a &mut parameter, and in a callee that takes
# its caller's drops as lent (the holder of refill_holders). The table of rustc's drops names no
# single place for it, and the refill lands where the borrows pass resolved the place of the drop
# (drops_gen.rs refill_target).
gen_cases+=(rdx_rr_branch rdx_rr_match rdx_rr_rebind rdx_rr_reborrow_phi rdx_rr_branch_local rdx_rr_param
    rdx_rr_lent_branch)
# An instance declares the destructor of each associated type of its impl, which names the
# instances of the Drop impls that its value reaches. It comes after them, wherever the source
# writes those Drop impls (assemble.rs flush_late): the Target of a Deref impl whose DerefMut
# impl a guard uses (rdx_rr_two_guards_field2), and the associated types of Iterator, Add,
# Deref, IntoIterator (two of them) and a generic Deref (rdx_order_destruct).
gen_cases+=(rdx_rr_two_guards_field2 rdx_order_destruct)
for name in "${gen_cases[@]}"; do
    write_config "$name"
    printf 'unwind_edges = ["%s::*"]\n' "$name" >> "$tmp/targets.toml"
    rm -rf "$tmp/tables" && mkdir -p "$tmp/tables"
    if ! drops_run "$name" COMMONWARE_DROPS2_WRITE "$tmp/tables"; then
        echo "FAIL gen_$name: the table run failed"; grep 'error' "$tmp/$name.drops.log" | head -3; failed=1; continue
    fi
    if ! gen_run "$name" "$tmp/tables"; then
        echo "FAIL gen_$name: extraction failed"; grep 'error' "$tmp/$name.gen.log" | head -3 | cut -c1-300; failed=1; continue
    fi
    if ! gen_lean "$name"; then
        echo "FAIL gen_$name: Lean rejects the generated file or its logs"; grep -E 'error' "$tmp/$name.lean.log" | head -3 | cut -c1-300; failed=1; continue
    fi
    echo "ok   gen_$name"
    if [ "$name" = rdx_uw_lent ]; then
        # St::write lends the state from before its call at the await of x: a lender that drops
        # that state logs 112 where Rust logs 132, and the check of q fails.
        f="$tmp/out/$name/Funs.lean"
        sed -i '/^def rdx_uw_lent.St.write.closure_0 /,/^def /{s/^  let self : rdx_uw_lent.St := \(t[0-9]*\)$/  let selfNew : rdx_uw_lent.St := \1/; s/^  pure (ret, self)$/  pure (ret, selfNew)/}' "$f"
        if ! grep -q '^  let selfNew : rdx_uw_lent.St' "$f" || ! grep -q '^  pure (ret, selfNew)' "$f"; then
            echo "FAIL gen_${name}_stale: the edit changes nothing"; failed=1
        elif gen_lean "$name"; then
            echo "FAIL gen_${name}_stale: a lender of the state before the call gives the logs of the Rust program"; failed=1
        elif ! grep -q 'some (true, 132)' "$tmp/$name.lean.log"; then
            echo "FAIL gen_${name}_stale: the edit breaks the file elsewhere than the check of q"; failed=1
        else
            echo "ok   gen_${name}_stale (a lender of the state before the call fails)"
        fi
    fi
    if [ "$name" = rdx_uw_paged_drop ]; then
        # The destructor of Sub lends the drops of the parts of the value it was given, not of
        # the parts as the drop method left them: the old 1 drops twice and the new 7 never, so
        # f logs P 112 where Rust logs P 172.
        f="$tmp/out/$name/Funs.lean"
        sed -i '/Sub.Drop.drop x (lent := \[/s/fun x =>/fun _ =>/g' "$f"
        if ! grep -q 'Sub.Drop.drop x (lent := \[fun _ =>' "$f" || grep -q 'Sub.Drop.drop x (lent := .*fun x =>' "$f"; then
            echo "FAIL gen_${name}_stale: the edit changes nothing"; failed=1
        elif gen_lean "$name"; then
            echo "FAIL gen_${name}_stale: a destructor that drops the parts it was given gives the log of the Rust program"; failed=1
        elif ! grep -q 'some (true, 172)' "$tmp/$name.lean.log"; then
            echo "FAIL gen_${name}_stale: the edit breaks the file elsewhere than the check of f"; failed=1
        else
            echo "ok   gen_${name}_stale (a destructor that drops the parts it was given fails)"
        fi
    fi
    if [ "$name" = rdx_uw_writer ]; then
        # The overflow of the flush drops the drained tip on its unwind edge. Without that drop
        # the writer drops first and the tip is lost: f at 2^63 logs P 329 where Rust logs P 1329.
        f="$tmp/out/$name/Funs.lean"
        mul='(U64.mul t[0-9]* (2 : U64))$'
        sed -i "/^def rdx_uw_writer.Wr.flush.closure_0 /,/^def /{/$mul/s/(letI : core.marker.Destruct rdx_uw_writer.D := rdx_uw_writer.D.instDestruct; core.mem.drop_glue_if) t[0-9]* full, //}" "$f"
        if grep -q "drop_glue_if) t[0-9]* full, .*$mul" "$f" || ! grep -q "$mul" "$f"; then
            echo "FAIL gen_${name}_stale: the edit changes nothing"; failed=1
        elif gen_lean "$name"; then
            echo "FAIL gen_${name}_stale: an overflow that loses the drained tip gives the logs of the Rust program"; failed=1
        elif ! grep -q 'some (true, 1329)' "$tmp/$name.lean.log"; then
            echo "FAIL gen_${name}_stale: the edit breaks the file elsewhere than the check of f"; failed=1
        else
            echo "ok   gen_${name}_stale (an overflow that loses the drained tip fails)"
        fi
    fi
    if [ "$name" = rdx_uw_meta ]; then
        # The cursor step of put fails while the previous entry is live, and its unwind edge
        # drops that entry. Without that drop the entry is lost: f at cursor 2 logs P 3749 where
        # Rust logs P 123749.
        f="$tmp/out/$name/Funs.lean"
        sub='(U64.sub (1 : U64) t[0-9]*)$'
        sed -i "/^def rdx_uw_meta.St.put /,/^def /{/$sub/s/M.unwinding (\[(letI[^[]*drop_glue)))) previous, /M.unwinding ([/}" "$f"
        if grep -q "previous, .*$sub" "$f" || ! grep -q "$sub" "$f"; then
            echo "FAIL gen_${name}_stale: the edit changes nothing"; failed=1
        elif gen_lean "$name"; then
            echo "FAIL gen_${name}_stale: a cursor step that loses the previous entry gives the logs of the Rust program"; failed=1
        elif ! grep -q 'some (true, 123749)' "$tmp/$name.lean.log"; then
            echo "FAIL gen_${name}_stale: the edit breaks the file elsewhere than the check of f"; failed=1
        else
            echo "ok   gen_${name}_stale (a cursor step that loses the previous entry fails)"
        fi
    fi
    if [ "$name" = rdx_uw_fnst ]; then
        # fill's drops run around the call of its callable, on the callable as it was before
        # the call: the logs are no longer those of the Rust program.
        f="$tmp/out/$name/Funs.lean"
        sed -i 's/Commonware.Std.FnSt.run make () (lent := lent_t5)/M.unwinding (lent_t5.map (· make)) (Commonware.Std.FnSt.run make ())/' "$f"
        if ! grep -q 'M.unwinding (lent_t5.map' "$f"; then
            echo "FAIL gen_${name}_stale: the edit changes nothing"; failed=1
        elif gen_lean "$name"; then
            echo "FAIL gen_${name}_stale: drops on the callable before its call give the logs of the Rust program"; failed=1
        else
            echo "ok   gen_${name}_stale (drops on the callable before its call fail)"
        fi
    fi
    if [ "$name" = rdx_uw_argl ]; then
        # Each closure handed to a lent giver drops the lent it is given: the drops of the edge
        # of the call are lost, and the logs are no longer those of the Rust program.
        f="$tmp/out/$name/Funs.lean"
        sed -i 's/(lent := lent_))/(lent := []))/' "$f"
        if grep -q '(lent := lent_))' "$f" || ! grep -q '(lent := \[\]))' "$f"; then
            echo "FAIL gen_${name}_nolent: the edit does not replace every handed closure's lent"; failed=1
        elif gen_lean "$name"; then
            echo "FAIL gen_${name}_nolent: closures that drop their lent give the logs of the Rust program"; failed=1
        else
            echo "ok   gen_${name}_nolent (closures that drop their lent fail)"
        fi
    fi
    if [ "$name" = rdx_cl_shim ]; then
        # Each callable used up by an FnOnce call without its shim: the drops of what it owns are
        # lost, and the logs are no longer those of the Rust program.
        f="$tmp/out/$name/Funs.lean"
        sed -i 's/Commonware.Std.Callable.shim cv_ /id /g' "$f"
        if grep -q 'Commonware.Std.Callable.shim' "$f" || ! grep -q '(id (Commonware.Std.Callable.call cv_' "$f"; then
            echo "FAIL gen_${name}_noshim: the edit does not remove every shim"; failed=1
        elif gen_lean "$name"; then
            echo "FAIL gen_${name}_noshim: callables used up without their shim give the logs of the Rust program"; failed=1
        else
            echo "ok   gen_${name}_noshim (callables used up without their shim fail)"
        fi
    fi
    if [ "$name" = rdx_cl_uncalled ]; then
        # Each callable dropped with a destructor that runs nothing: the drops of what it owns are
        # lost, and the logs are no longer those of the Rust program.
        f="$tmp/out/$name/Funs.lean"
        sed -i 's/:= instDestructCallable;/:= core.marker.Destruct.none;/g' "$f"
        if grep -q 'instDestructCallable' "$f" || ! grep -q 'Destruct.none; core.mem.drop_glue' "$f"; then
            echo "FAIL gen_${name}_nodrop: the edit does not replace every destructor of a callable"; failed=1
        elif gen_lean "$name"; then
            echo "FAIL gen_${name}_nodrop: callables that drop nothing give the logs of the Rust program"; failed=1
        else
            echo "ok   gen_${name}_nodrop (callables that drop nothing fail)"
        fi
    fi
    if [ "$name" = rdx_uw_refill_part ]; then
        # The holder without the new part: the drop of the guard sees the old part, and the logs
        # are no longer those of the Rust program.
        f="$tmp/out/$name/Funs.lean"
        sed -i '/ := { t[0-9]* with cached := t[0-9]* }$/d' "$f"
        if grep -q '{ t[0-9]* with cached := ' "$f" || ! grep -q '{ c with cached := ' "$f"; then
            echo "FAIL gen_${name}_stale: the edit does not remove the refill of the holder"; failed=1
        elif gen_lean "$name"; then
            echo "FAIL gen_${name}_stale: a guard that drops the old part gives the logs of the Rust program"; failed=1
        else
            echo "ok   gen_${name}_stale (a guard that drops the old part fails)"
        fi
    fi
    if [ "$name" = rdx_rr_refmut ]; then
        # The leaf drops the guard from before the replace instead of the holder that the
        # write-back of deref_mut gives: the cell gets the old part back.
        f="$tmp/out/$name/Funs.lean"
        sed -i 's/M.unwinding \[core.cell.RefMut.drop t[0-9]*\] ((letI : core.marker.Destruct rdx_rr_refmut.D/M.unwinding [core.cell.RefMut.drop s_3_] ((letI : core.marker.Destruct rdx_rr_refmut.D/' "$f"
        if ! grep -q 'M.unwinding \[core.cell.RefMut.drop s_3_\] ((letI : core.marker.Destruct rdx_rr_refmut.D' "$f"; then
            echo "FAIL gen_${name}_stale: the edit does not replace the holder"; failed=1
        elif gen_lean "$name"; then
            echo "FAIL gen_${name}_stale: a guard with the old part gives the values of the Rust program"; failed=1
        else
            echo "ok   gen_${name}_stale (a guard with the old part fails)"
        fi
    fi
    if [ "$name" = rdx_rr_local ]; then
        # The holder of x without the new part, which the reference r writes: x drops the old
        # part a second time.
        f="$tmp/out/$name/Funs.lean"
        sed -i '/^  let \(t[0-9]*\) : (Bool × (Option rdx_rr_local.D)) := (\1.1, t[0-9]*)$/d' "$f"
        if grep -q ' := (t[0-9]*.1, t[0-9]*)$' "$f" || ! grep -q ' := (x.1, t[0-9]*)$' "$f"; then
            echo "FAIL gen_${name}_stale: the edit does not remove the refill of the holder"; failed=1
        elif gen_lean "$name"; then
            echo "FAIL gen_${name}_stale: x with the old part gives the logs of the Rust program"; failed=1
        else
            echo "ok   gen_${name}_stale (x with the old part fails)"
        fi
    fi
    if [ "$name" = rdx_rr_branch ]; then
        # On both branches the leaf drops the guard from before the replace instead of the
        # holder that the write-back of deref_mut gives: the cell gets the old part back.
        f="$tmp/out/$name/Funs.lean"
        sed -i 's/M.unwinding \[core.cell.RefMut.drop t[0-9]*\] ((letI : core.marker.Destruct rdx_rr_branch.D/M.unwinding [core.cell.RefMut.drop s_4_] ((letI : core.marker.Destruct rdx_rr_branch.D/' "$f"
        if [ "$(grep -c 'M.unwinding \[core.cell.RefMut.drop s_4_\] ((letI : core.marker.Destruct rdx_rr_branch.D' "$f")" != 2 ]; then
            echo "FAIL gen_${name}_stale: the edit does not replace the holder on both branches"; failed=1
        elif gen_lean "$name"; then
            echo "FAIL gen_${name}_stale: a guard with the old part gives the values of the Rust program"; failed=1
        else
            echo "ok   gen_${name}_stale (a guard with the old part fails)"
        fi
    fi
    if [ "$name" = rdx_rr_branch_local ]; then
        # The holder of x without the new part on both branches: x drops the old part a second
        # time, and the panic of that drop aborts.
        f="$tmp/out/$name/Funs.lean"
        sed -i '/^    let \(t[0-9]*\) : (Bool × (Option rdx_rr_branch_local.D)) := (\1.1, t[0-9]*)$/d' "$f"
        if grep -q ' := (t[0-9]*.1, t[0-9]*)$' "$f" || [ "$(grep -c ' := (x.1, t[0-9]*)$' "$f")" != 2 ]; then
            echo "FAIL gen_${name}_stale: the edit does not remove the refill of the holder"; failed=1
        elif gen_lean "$name"; then
            echo "FAIL gen_${name}_stale: x with the old part gives the logs of the Rust program"; failed=1
        else
            echo "ok   gen_${name}_stale (x with the old part fails)"
        fi
    fi
    if [ "$name" = rdx_rr_lent_branch ]; then
        # The lent entries get the caller's guard from before the replace instead of the holder:
        # the cell gets the old part back.
        f="$tmp/out/$name/Funs.lean"
        sed -i '/^    let t[0-9]* : (core.cell.RefMut (Bool × (Option rdx_rr_lent_branch.D))) := t[0-9]*$/d' "$f"
        if grep -q '^    let t[0-9]* : (core.cell.RefMut (Bool × (Option rdx_rr_lent_branch.D))) := t[0-9]*$' "$f" || [ "$(grep -c ':= s_1_$' "$f")" != 2 ]; then
            echo "FAIL gen_${name}_stale: the edit does not remove the refill of the holder"; failed=1
        elif gen_lean "$name"; then
            echo "FAIL gen_${name}_stale: lent entries on the old guard give the values of the Rust program"; failed=1
        else
            echo "ok   gen_${name}_stale (lent entries on the old guard fail)"
        fi
    fi
    if [ "$name" = rdx_uw_offn ]; then
        # Each closure without state as a callable that runs no lent: the drops of fill's and
        # fill_twice's unwind edges are lost, and the logs are no longer those of the Rust program.
        f="$tmp/out/$name/Funs.lean"
        sed -i 's/(Commonware.Std.FnSt.ofFn1 \([a-z0-9_]*\))/(Commonware.Std.FnSt.mk (fun _ a_ => do let r_ ← \1 a_; pure (r_, ())) ())/' "$f"
        if grep -q 'Commonware.Std.FnSt.ofFn1' "$f" || ! grep -q 'Commonware.Std.FnSt.mk (fun _ a_' "$f"; then
            echo "FAIL gen_${name}_nolent: the edit does not replace every ofFn1"; failed=1
        elif gen_lean "$name"; then
            echo "FAIL gen_${name}_nolent: closures that run no lent give the logs of the Rust program"; failed=1
        else
            echo "ok   gen_${name}_nolent (closures that run no lent fail)"
        fi
    fi
    [ "$name" = rd_partial ] || continue
    # A table that loses the flag set of a move, or a guarded drop, gives other logs.
    cp "$tmp/tables/$name.drops" "$tmp/drops.orig"
    for edit in '/^S /s/:\([0-9]*\)=0/:\1=1/' 's/ f \([0-9]*\) { } { d \([]0-9*.@[]*\) }/ f \1 { } { }/'; do
        sed "$edit" "$tmp/drops.orig" > "$tmp/tables/$name.drops"
        if cmp -s "$tmp/drops.orig" "$tmp/tables/$name.drops"; then
            echo "FAIL gen_$name: the edit $edit changes nothing"; failed=1
        elif gen_run "$name" "$tmp/tables" && gen_lean "$name"; then
            echo "FAIL gen_$name: a table changed by $edit gives the logs of the Rust program"; failed=1
        else
            echo "ok   gen_$name ($edit fails)"
        fi
    done
done
# A body that unwind_edges does not select ends at a panic without the drops of its unwind edge:
# rdx_uw_call extracted without the key, whose panic Rust unwinds with two drops (P 21).
write_config rdx_uw_call
rm -rf "$tmp/tables" && mkdir -p "$tmp/tables"
if drops_run rdx_uw_call COMMONWARE_DROPS2_WRITE "$tmp/tables" && gen_run rdx_uw_call "$tmp/tables" \
    && { grep '^import ' "$tmp/out/rdx_uw_call/Stubs.lean"; joined_parts "$tmp/out/rdx_uw_call"; \
        cat "$here/lean/rdx_uw_call_plain.lean"; } > "$tmp/plain.lean" \
    && (cd "$lean_dir" && ${LAKE:-lake} env lean "$tmp/plain.lean") > "$tmp/plain.lean.log" 2>&1; then
    echo "ok   gen_plain_rdx_uw_call"
else
    echo "FAIL gen_plain_rdx_uw_call: a body without unwind_edges does not end at its panic"; grep -E 'error' "$tmp/plain.lean.log" "$tmp/rdx_uw_call.gen.log" 2>/dev/null | head -3 | cut -c1-300; failed=1
fi
# The Rust side of the rdx_* cases: cargo test runs each and checks the logs that lean/rdx_*.lean
# states of the generated Lean.
(cd "$here/droplogs" && RUSTC_WRAPPER= CARGO_TARGET_DIR="$target/droplogs" cargo "+$toolchain" test --quiet --offline) > "$tmp/droplogs.log" 2>&1 \
    && echo "ok   droplogs: cargo test" || { echo "FAIL droplogs: cargo test"; grep -E 'panicked|error' "$tmp/droplogs.log" | head -3; failed=1; }
# A callee that changes a value it borrows by &mut and then panics: Rust drops the value as the
# callee left it while it unwinds, and the model holds the value from before the call unless the
# callee takes the drops as lent. Refused: a callee whose body unwind_edges does not select
# (rdx_uw_mut with only f selected, rdx_uw_lentsync with only f and its future), that the key
# sync_lent does not name (rdx_uw_unnamed), whose body is not generated (rdx_uw_opaque), a
# trait method at a type parameter (rdx_uw_generic), a function of a dependency that is not on
# UNWIND_UNCHANGED (rdx_uw_truncate: Vec::truncate sets the length, then drops the tail), and a
# lent await whose future unwind_edges does not select (rdx_uw_lent with only f selected: the
# future would not run its lent), and an impl of Iterator::next whose body unwind_edges does not
# select (rdx_uw_iter: its instance field would drop the caller's drops unrun; rdx_uw_iter2:
# next_back). Refused too: a generated poll that calls a function which may
# change the poll's state by &mut before it panics, whose state the poll could not hand back as
# Rust leaves it (rdx_hb_neg: Vec::truncate, rdx_hb_neg_clear and _retain: Vec::clear and
# Vec::retain, _helper: a function of the crate, _trait: a trait method at a type parameter),
# and a poll that holds a view of its state
# (IndexMut::index_mut) whose write-back waits across a panic site (rdx_hb_view_call, _poll,
# _assert, _nested, _helper). Refused too, though the call changes nothing before it panics: a
# call that UNWIND_UNCHANGED does not list (rdx_hb_neg_getmut: Pin::get_mut, rdx_hb_neg_asmut:
# Option::as_mut), and an unsafe function that unsafe_models does not list (rdx_hb_neg_unchecked).
# Refused too: a Drop impl whose drop method changes a field it drops after it, where that method
# takes no lent (rdx_uw_paged_drop with only f selected), and such a Drop impl of an enum
# (rdx_uw_dropwrite_enum): the destructor would drop the parts of the value it was given.
# tests/droplogs refused_logs runs each in Rust.
neg_unwind=(
    "rdx_uw_rpit_data|rdx_uw_rpit_data|rdx_uw_rpit_data::*|rdx_uw_rpit_data.rs:.*the future of a trait method at a type this body does not know.*<Dat as Store>::put .*returns a future of type Fut, a data type whose drop runs code"
    "rdx_uw_rpit_named|rdx_uw_rpit_named|rdx_uw_rpit_named::*|rdx_uw_rpit_named.rs:.*<Named as Store>::put .*returns a future of type Fut, a data type whose drop runs code"
    "rdx_uw_rpit_dyn|rdx_uw_rpit_dyn|rdx_uw_rpit_dyn::*|rdx_uw_rpit_dyn.rs:.*<Dyn as Store>::put .*returns a future of type dyn .*which is no coroutine and no data type"
    "rdx_uw_rpit_data_unselected|rdx_uw_rpit_data|rdx_uw_rpit_data::nothing|rdx_uw_rpit_data.rs:.*is the future of a trait method, which the translation writes as a computation.*<Dat as Store>::put .*a data type whose drop runs code"
    "rdx_uw_paged_drop_unselected|rdx_uw_paged_drop|rdx_uw_paged_drop::f|rdx_uw_paged_drop.rs:33:15: .*the drop method of Sub may change the field a, which its destructor drops after it.*sync_lent names and unwind_edges selects takes the drops of the fields as lent instead"
    "rdx_uw_dropwrite_enum|rdx_uw_dropwrite_enum|rdx_uw_dropwrite_enum::*|rdx_uw_dropwrite_enum.rs:27:26: .*the drop method of E may change self as a whole, which its destructor drops after it"
    "rdx_uw_mut_unselected|rdx_uw_mut|rdx_uw_mut::f|rdx_uw_mut.rs:.*that the call borrows by &mut.*unwind_edges does not select its body"
    "rdx_uw_unnamed|rdx_uw_unnamed|rdx_uw_unnamed::*|rdx_uw_unnamed.rs:.*that the call borrows by &mut.*the targets key sync_lent does not name it"
    "rdx_uw_lentsync_unselected|rdx_uw_lentsync|rdx_uw_lentsync::f\", \"rdx_uw_lentsync::inner|rdx_uw_lentsync.rs:.*runs the drops this body was lent.*unwind_edges does not select its body"
    "rdx_uw_opaque|rdx_uw_opaque|rdx_uw_opaque::*|rdx_uw_opaque.rs:.*that the call borrows by &mut.*its body is not generated"
    "rdx_uw_generic|rdx_uw_generic|rdx_uw_generic::*|rdx_uw_generic.rs:.*that the call borrows by &mut.*a method of a trait"
    "rdx_uw_truncate|rdx_uw_truncate|rdx_uw_truncate::*|rdx_uw_truncate.rs:.*alloc::vec::Vec::truncate drops a value of type"
    "rdx_uw_lent_unselected|rdx_uw_lent|rdx_uw_lent::f|rdx_uw_lent.rs:.*unwind_edges does not select its body"
    "rdx_hb_neg|rdx_hb_neg|rdx_hb_neg::*|rdx_hb_neg.rs:.*alloc::vec::Vec::truncate borrows the state of this poll by &mut and may change it before it panics"
    "rdx_hb_neg_clear|rdx_hb_neg_clear|rdx_hb_neg_clear::*|rdx_hb_neg_clear.rs:.*alloc::vec::Vec::clear borrows the state of this poll by &mut and may change it before it panics"
    "rdx_hb_neg_retain|rdx_hb_neg_retain|rdx_hb_neg_retain::*|rdx_hb_neg_retain.rs:.*alloc::vec::Vec::retain borrows the state of this poll by &mut and may change it before it panics"
    "rdx_hb_neg_helper|rdx_hb_neg_helper|rdx_hb_neg_helper::*|rdx_hb_neg_helper.rs:.*rdx_hb_neg_helper::reset borrows the state of this poll by &mut and may change it before it panics"
    "rdx_hb_neg_trait|rdx_hb_neg_trait|rdx_hb_neg_trait::*|rdx_hb_neg_trait.rs:.*rdx_hb_neg_trait::Clean::clean borrows the state of this poll by &mut and may change it before it panics"
    "rdx_hb_view_call|rdx_hb_view_call|rdx_hb_view_call::*|rdx_hb_view_call.rs:.*a view of the state of this poll waits for its write-back here"
    "rdx_hb_view_poll|rdx_hb_view_poll|rdx_hb_view_poll::*|rdx_hb_view_poll.rs:.*a view of the state of this poll waits for its write-back here"
    "rdx_hb_view_assert|rdx_hb_view_assert|rdx_hb_view_assert::*|rdx_hb_view_assert.rs:.*a view of the state of this poll waits for its write-back here"
    "rdx_hb_view_helper|rdx_hb_view_helper|rdx_hb_view_helper::*|rdx_hb_view_helper.rs:.*a view of the state of this poll waits for its write-back here"
    "rdx_hb_neg_unchecked|rdx_hb_neg_unchecked|rdx_hb_neg_unchecked::*|rdx_hb_neg_unchecked.rs:.*call of unsafe function core::pin::Pin_RefT::get_unchecked_mut, which is not listed under unsafe_models"
    "rdx_hb_neg_getmut|rdx_hb_neg_getmut|rdx_hb_neg_getmut::*|rdx_hb_neg_getmut.rs:.*core::pin::Pin_RefT::get_mut borrows the state of this poll by &mut and may change it before it panics"
    "rdx_hb_neg_asmut|rdx_hb_neg_asmut|rdx_hb_neg_asmut::*|rdx_hb_neg_asmut.rs:.*core::option::Option::as_mut borrows the state of this poll by &mut and may change it before it panics"
    "rdx_hb_view_nested|rdx_hb_view_nested|rdx_hb_view_nested::*|rdx_hb_view_nested.rs:.*a view of the state of this poll waits for its write-back here"
    "rdx_uw_iter_unselected|rdx_uw_iter|rdx_uw_iter::f\", \"rdx_uw_iter::twice\", \"rdx_uw_iter::g|rdx_uw_iter.rs:.*whose class field takes the drops of the caller's unwind edge as lent.*unwind_edges does not select its body"
    "rdx_uw_iter2_back|rdx_uw_iter2|rdx_uw_iter2::h\", \"rdx_uw_iter2::Ends::Iterator::next\", \"rdx_uw_iter2::Outer::Iterator::next|rdx_uw_iter2.rs:.*impl of core::iter::traits::double_ended::DoubleEndedIterator::next_back, whose class field takes the drops of the caller's unwind edge as lent.*unwind_edges does not select its body"
    # A call through a callable value whose unwind edge drops an argument the callable changed
    # (fnstate.rs arg_lent): Rust drops it as the call left it (tests/droplogs refused_logs). Only
    # a callable parameter of a lent giver and the closure its caller hands there take that drop
    # as lent. Refused: a function pointer, a closure in a field or in an Option of the lent
    # giver's parameter, a returned closure, a closure without state at a root whose callable has
    # state, a function item or a closure that keeps a mutable borrow handed to a lent giver, and
    # a handed closure whose body unwind_edges does not select and that can unwind.
    "rdx_argl_fnptr|rdx_argl_fnptr|rdx_argl_fnptr::*|rdx_argl_fnptr.rs:20:5: .*called through a value whose Lean type takes no lent"
    "rdx_argl_field|rdx_argl_field|rdx_argl_field::*|rdx_argl_field.rs:25:5: .*called through a value whose Lean type takes no lent"
    "rdx_argl_ret|rdx_argl_ret|rdx_argl_ret::*|rdx_argl_ret.rs:29:5: .*called through a value whose Lean type takes no lent"
    "rdx_argl_option|rdx_argl_option|rdx_argl_option::*|rdx_argl_option.rs:21:9: .*called through a value whose Lean type takes no lent"
    "rdx_argl_twice_root|rdx_argl_twice_root|rdx_argl_twice_root::*|rdx_argl_twice_root.rs:26:5: .*a closure without state that takes a mutable reference goes to a root whose callable has state"
    "rdx_argl_item|rdx_argl_item|rdx_argl_item::*|rdx_argl_item.rs:29:5: .*is no closure made in this body nor such a parameter of this body"
    "rdx_argl_borrow|rdx_argl_borrow|rdx_argl_borrow::*|rdx_argl_borrow.rs:25:5: .*a closure that keeps a mutable borrow goes to a parameter whose callable takes lent over its &mut arguments"
    "rdx_argl_unselected|rdx_argl_unselected|rdx_argl_unselected::reset_slot|rdx_argl_unselected.rs:[0-9]*:[0-9]*: .*it can unwind here, and unwind_edges does not select its body"
    "neg_cl_box|neg_cl_box|neg_cl_box::*|neg_cl_box.rs:21:42: .*a closure that captures a value whose destructor can run code is given to std::boxed::Box::<T>::new"
    # A callable that owns a value whose drop runs code, where a generic callee holds its callable
    # type parameter as a plain function: an Fn closure under an FnOnce bound (Rust's shim drops
    # it), a caller's parameter put in a struct, an FnOnce closure called, a struct dropped
    # uncalled, and the bound of another callable parameter.
    "neg_cl_held_shim|neg_cl_held_shim|neg_cl_held_shim::*|neg_cl_held_shim.rs:37:5: .*is given to run_hold, which takes it as a plain function without its destructor"
    "neg_cl_held_outer|neg_cl_held_outer|neg_cl_held_outer::*|neg_cl_held_outer.rs:34:5: .*is given to outer, which hands it to a model that cannot run its destructor when it drops it, or where a generic function takes it as a plain function"
    "neg_cl_held_once|neg_cl_held_once|neg_cl_held_once::*|neg_cl_held_once.rs:37:5: .*is given to run_hold, which takes it as a plain function without its destructor"
    "neg_cl_held_drop|neg_cl_held_drop|neg_cl_held_drop::*|neg_cl_held_drop.rs:31:5: .*is given to drop_hold, which takes it as a plain function without its destructor"
    "neg_cl_held_bound|neg_cl_held_bound|neg_cl_held_bound::*|neg_cl_held_bound.rs:30:5: .*is given to feed, which takes it as a plain function without its destructor"
    # A drop and replace of the whole value behind a RefMut whose old part panics: the cleanup
    # block moves in an aggregate that the table of rustc's drops does not name, so the holder of
    # the guard cannot get it (drops_gen.rs local_refills). tests/droplogs refused_logs runs it.
    "rdx_rr_whole|rdx_rr_whole|rdx_rr_whole::*|rdx_rr_whole.rs:26:5: .*a value that the table of rustc's drops does not name, and a later drop of the chain drops the value that holds it"
    # A guard moved into a closure is refused where it moves: the drop of the closure would not
    # drop it (rdx_rr_closure).
    "rdx_rr_closure|rdx_rr_closure|rdx_rr_closure::*|rdx_rr_closure.rs:27:19: .*goes into a closure or a trait object, whose drop the translation does not run"
    # A drop and replace through a reference that control flow picks between two owners: the
    # borrows pass refuses the use after the join. tests/droplogs refused_logs runs it.
    "rdx_rr_owners|rdx_rr_owners|rdx_rr_owners::*|rdx_rr_owners.rs:28:5: .*conflicting mutable borrow: predecessors disagree on the borrowed place"
    # The destructor of an associated type follows the Drop impls its value reaches. One that is
    # not extracted, where no body drops the type, is refused at the impl (assemble.rs functions).
    "neg_order_destruct_root|neg_order_destruct_root|neg_order_destruct_root::*|neg_order_destruct_root.rs:12:1: .*the destructor of an associated type of <Once as std::iter::Iterator> reaches DA, whose Drop impl is not extracted"
)
for row in "${neg_unwind[@]}"; do
    IFS='|' read -r label name key want <<< "$row"
    write_config "$name"
    printf 'unwind_edges = ["%s"]\n' "$key" >> "$tmp/targets.toml"
    rm -rf "$tmp/tables" && mkdir -p "$tmp/tables"
    if drops_run "$name" COMMONWARE_DROPS2_WRITE "$tmp/tables" && ! gen_run "$name" "$tmp/tables" \
        && grep -q "commonware-extractor: .*$want" "$tmp/$name.gen.log"; then
        echo "ok   neg_gen_$label"
    else
        echo "FAIL neg_gen_$label: an unwind edge that drops a value as the model does not hold it is not refused"; grep error "$tmp/$name.gen.log" | head -2 | cut -c1-300; failed=1
    fi
done
# A handed closure whose body unwind_edges does not select and that cannot unwind never panics,
# so it owes no lent: accepted, its value takes the lent (rdx_argl_quiet).
write_config rdx_argl_quiet
printf 'unwind_edges = ["rdx_argl_quiet::reset_slot"]\n' >> "$tmp/targets.toml"
rm -rf "$tmp/tables" && mkdir -p "$tmp/tables"
if drops_run rdx_argl_quiet COMMONWARE_DROPS2_WRITE "$tmp/tables" && gen_run rdx_argl_quiet "$tmp/tables" \
    && grep -q '(lent := lent_))' "$tmp/out/rdx_argl_quiet/Funs.lean"; then
    echo "ok   gen_rdx_argl_quiet"
else
    echo "FAIL gen_rdx_argl_quiet: a handed closure that cannot unwind is refused"; failed=1
fi
# An extraction without the table of rustc's drops is refused.
write_config rd_l1
(cd "$here/inputs" && COMMONWARE_EXTRACT_TARGETS="$tmp/targets.toml" COMMONWARE_EXTRACT_OUT="$tmp/out" \
    COMMONWARE_EXTRACT_MODELS="$lean_dir/Commonware/Std" \
    "$driver" --edition 2021 --crate-type lib --crate-name rd_l1 -C overflow-checks=on -C debug-assertions=on \
    --emit=metadata --out-dir "$tmp" "$here/inputs/rd_l1.rs") > "$tmp/notable.log" 2>&1
if grep -q "commonware-extractor: .*COMMONWARE_DROPS2_GEN names no table" "$tmp/notable.log"; then
    echo "ok   neg_gen_no_table"
else
    echo "FAIL neg_gen_no_table: accepted a body without the table of its drops"; failed=1
fi
# The guard of the generated files (Core/ExtractedGuard.lean), on mutants of a generated file of
# verification/lean, whose modules must be built: a name removed or an extra instance fails, and
# hand instances of high priority change no declaration.
LAKE="${LAKE:-lake}" python3 -I "$here/guard_mutants.py" "$lean_dir" || failed=1
exit $failed
