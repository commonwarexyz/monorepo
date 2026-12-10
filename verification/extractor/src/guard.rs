//! The generated files under Core/ExtractedGuard.lean: Lean's search finds no instance of a
//! class that stands for a Rust trait there, so every instance argument that generated code
//! does not name fails to elaborate where it is used.
//!
//! ```text
//!  import Commonware.Core.ExtractedGuard   (Stubs.lean, imported by the rest)
//!  extracted_no_search B1 B2 .. | O1 .. | M1 ..
//!                                          after the options of each file: the bridges, the
//!                                          open classes and the classes of the models
//!  instance N : C T ..                     each instance of a Rust class has a name ...
//!  attribute [-instance] N                 ... and is hidden right after it
//!  extracted_end                           the last line of each file
//! ```

use crate::ir::Res;

/// Whether the generated files run under the guard.
pub const ON: bool = true;

pub const IMPORT: &str = "import Commonware.Core.ExtractedGuard\n";
/// The key of the count of generated files written under the guard (stats.rs).
pub const FILES: &str = "guard files";
pub const END: &str = "\nextracted_end\n";

/// The hand instances that Lean's search may still use in generated code: each gives, at
/// another class, an instance that the code already names. Core/ExtractedGuard.lean checks
/// that every instance binder of each is of a Rust class or TypeEq, so in a generated file it
/// finds only a letI, a binder of the definition or another bridge. Every file lists them all,
/// and the guard skips those the file does not import. Each row: the instance, and why it
/// cannot pick an impl that rustc did not choose.
pub const BRIDGES: &[(&str, &str)] = &[
    (
        "instPinnedItem",
        "Iterator.Pinned I (Iterator.Item I) from [Iterator I]: the same next and size_hint, under the bound that fixes the item type to the iterator's own (Std/IterPinned.lean)",
    ),
    (
        "instIteratorOfPinned",
        "Iterator I from [Iterator.Pinned I T]: the next and size_hint of the bound, with item type T (Std/IterPinned.lean)",
    ),
    (
        "instIntoIteratorOfPinned",
        "IntoIterator S from [IntoIterator.Pinned S T]: the into_iter and iterator type of the bound (Std/IterPinned.lean)",
    ),
    (
        "instIteratorIntoIterPinned",
        "Iterator (IntoIterator.IntoIter S) from [IntoIterator.Pinned S T]: the iterator of the bound (Std/IterPinned.lean)",
    ),
    (
        "instDestructIntoIterPinned",
        "Destruct (IntoIterator.IntoIter S) from [IntoIterator.Pinned S T]: the destructor of the bound's iterator (Std/IterPinned.lean)",
    ),
    (
        "instShlOfOutput_Self",
        "Shl Self Rhs from [Shl.Output_Self Self Rhs]: the shift of the bound, whose output type is Self (Std/CoreOps.lean)",
    ),
    (
        "instIteratorOfItem__Array_U8_",
        "Iterator I from [Iterator.Item__Array_U8_ I]: the next and size_hint of the bound, with item type Array U8 (Std/Adapters.lean)",
    ),
    (
        "instItem__Array_U8_OfTypeEqItemArrayU8",
        "Iterator.Item__Array_U8_ I from [Iterator I] whose item type is Array U8 (a TypeEq binder, whose one instance is the identity): the next and size_hint of that instance (Std/Adapters.lean)",
    ),
    (
        "Commonware.Std.instTypeEq",
        "TypeEq A A: the identity, so a value is cast only to a type that is the same type (Std/Adapters.lean)",
    ),
    (
        "Commonware.Std.instIntoIteratorPinnedAwaits",
        "IntoIterator.Pinned (Awaits C D R) (Future R) from [IntoIterator.Pinned C D] [Destruct D]: the items of the collection C, each handed out as the computation that polls it (poll.rs embed_items, Std/TryJoinAll.lean)",
    ),
    (
        "Commonware.Std.instDestructAwaits",
        "Destruct (Awaits C D R) from [Destruct C]: the destructor of the collection (Std/TryJoinAll.lean)",
    ),
    // The canonical instances of the Lean classes that give literals and keys their meaning.
    (
        "UInt8.instOfNat",
        "the literal n of u8 is n: rustc rejects a literal out of the range of its type",
    ),
    ("UInt16.instOfNat", "the literal n of u16 is n, as for u8"),
    ("UInt32.instOfNat", "the literal n of u32 is n, as for u8"),
    ("UInt64.instOfNat", "the literal n of u64 is n, as for u8"),
    (
        "Int8.instOfNat",
        "the literal n of i8 is n, as for u8: a negative constant is the negation of one",
    ),
    ("Int16.instOfNat", "the literal n of i16 is n, as for i8"),
    ("Int32.instOfNat", "the literal n of i32 is n, as for i8"),
    ("Int64.instOfNat", "the literal n of i64 is n, as for i8"),
    (
        "instOfNatUsize",
        "the literal n of usize is n, as for u8 (Core/Scalars.lean)",
    ),
    (
        "instOfNatIsize",
        "the literal n of isize is n, as for i8 (Core/Scalars.lean)",
    ),
    (
        "instOfNatNat",
        "the literal n of Nat is n: a size or an index of the model",
    ),
    (
        "instOfNat",
        "the literal n of Int is n: a value of the encoding of a cell (Core/Cells.lean)",
    ),
    (
        "UInt8.instOrd",
        "the order of u8: the order of its value, as Ord for u8",
    ),
    ("UInt16.instOrd", "the order of u16, as for u8"),
    ("UInt32.instOrd", "the order of u32, as for u8"),
    ("UInt64.instOrd", "the order of u64, as for u8"),
    (
        "Int8.instOrd",
        "the order of i8: the signed order of its value, as Ord for i8",
    ),
    ("Int16.instOrd", "the order of i16, as for i8"),
    ("Int32.instOrd", "the order of i32, as for i8"),
    ("Int64.instOrd", "the order of i64, as for i8"),
    (
        "instOrdUsize",
        "the order of usize, as for u8 (Core/Scalars.lean)",
    ),
    (
        "instOrdIsize",
        "the order of isize, as for i8 (Core/Scalars.lean)",
    ),
    (
        "instOrdNat",
        "the order of Nat: a size or an index of the model",
    ),
    ("instOrdBool", "false before true, as Ord for bool"),
    (
        "instOrdChar",
        "the order of the code point, as Ord for char",
    ),
    (
        "String.instOrd",
        "lexicographic by character: the byte order of UTF-8, as Ord for str and String",
    ),
    (
        "instOrdOption",
        "None first, then Some by the order of the value, as Ord for Option<T>",
    ),
    (
        "Array.instOrd",
        "lexicographic by the order of the elements, a prefix first, as Ord for Vec<T>, [T; N] and [T], all Array T in Lean",
    ),
    (
        "instDecidableEqUInt8",
        "decides Lean's = on u8, which is == of u8",
    ),
    (
        "instDecidableEqUInt16",
        "decides Lean's = on u16, which is == of u16",
    ),
    (
        "instDecidableEqUInt32",
        "decides Lean's = on u32, which is == of u32",
    ),
    (
        "instDecidableEqUInt64",
        "decides Lean's = on u64, which is == of u64",
    ),
    (
        "instDecidableEqInt8",
        "decides Lean's = on i8, which is == of i8",
    ),
    (
        "instDecidableEqInt16",
        "decides Lean's = on i16, which is == of i16",
    ),
    (
        "instDecidableEqInt32",
        "decides Lean's = on i32, which is == of i32",
    ),
    (
        "instDecidableEqInt64",
        "decides Lean's = on i64, which is == of i64",
    ),
    (
        "instDecidableEqUsize",
        "decides Lean's = on usize, which is == of usize (Core/Scalars.lean)",
    ),
    (
        "instDecidableEqIsize",
        "decides Lean's = on isize, which is == of isize (Core/Scalars.lean)",
    ),
    (
        "instDecidableEqNat",
        "decides Lean's = on Nat: a size or an index of the model",
    ),
    (
        "instDecidableEqBool",
        "decides Lean's = on bool, which is == of bool: also the condition of an if",
    ),
    (
        "instDecidableEqChar",
        "decides Lean's = on char, which is == of char",
    ),
    (
        "instDecidableEqString",
        "decides Lean's = on String, which is == of str and String: the same characters",
    ),
    (
        "Option.instDecidableEq",
        "decides Lean's = on Option, which is == of Option<T> where Lean's = is == of T",
    ),
    (
        "instDecidableEqProd",
        "decides Lean's = on a pair, which is == of (A, B) where Lean's = is == of A and B",
    ),
    (
        "Array.instDecidableEq",
        "decides Lean's = on Array, which is == of Vec<T>, [T; N] and [T] where Lean's = is == of T",
    ),
    (
        "instDecidableEqPUnit",
        "decides Lean's = on (), which is == of ()",
    ),
];

/// The classes declared under Commonware whose instances generated code takes from Lean's
/// search. Each stands for how a model stores, polls or drops a value and for no Rust trait,
/// and its instances are one per Lean head, where the head is the Lean type of the Rust type
/// rustc gave: no instance is a choice between impls that rustc made. No two instances of one
/// priority may meet one goal (Core/ExtractedGuard.lean checkUnique, in each generated file and
/// over the whole library), and a generated file fails where it took an instance of lower
/// priority at a goal a higher one meets (checkFallback). Each row: the class, and what its
/// instances decide.
pub const MODEL_CLASSES: &[(&str, &str)] = &[
    (
        "Commonware.Cell",
        "how a cell of the world stores a value of a type (Core/Cells.lean): one instance per Lean type of first-order data, which cells.rs requires of the value of every lock, atomic and channel",
    ),
    (
        "Commonware.RInt",
        "the width and the sign of a Rust integer type: one instance per Lean integer type",
    ),
    (
        "Commonware.Std.Awaitable Commonware.Std.Pollable Commonware.Std.PollOnce",
        "the output of a future and how a hand model awaits or polls it: one instance per Lean future type (Future T, a Handle, a Shared future)",
    ),
    (
        "Commonware.Std.Collections.Borrows",
        "K: Borrow<Q> at a map lookup: one instance, the identity at one Lean type. A Rust impl between two Rust types that Lean writes as one type is std's (String and str, Vec<T> and [T], Box<T> and T), and one between two Lean types finds no instance and fails the build",
    ),
    (
        "Commonware.Std.IntoItems",
        "the items extend takes from its argument: one instance at Array T (a Vec, an array or a slice yields its elements first to last), and one of lower priority at an iterator, through its Iterator instance, which the guard gives",
    ),
    (
        "Commonware.Std.ItemDrop",
        "how a hand model of an iterator adapter drops an item it does not hand out: one instance per adapter type, with the destructor of the item that the guard gives",
    ),
    (
        "Commonware.Std.SumFold",
        "how Iterator::sum folds the items of an impl of Sum that is a fold (Std/IterMore.lean): one instance per integer type, its 0 and its checked addition",
    ),
    (
        "Commonware.Std.Lends",
        "what a handle leaves in the place it borrows: one instance per handle type of a hand model (a map entry, an extracting iterator, a callable with state)",
    ),
    (
        "Commonware.Std.LendsItem",
        "where a mutable iterator puts back the item its last next took (Std/IterMut.lean): one instance per iterator type of a hand model",
    ),
    (
        "Commonware.Std.TryOutputDrops",
        "the destructors of the value and the error of a future whose output is a Result: one instance, at Future (Result T E), made of the instances of Destruct T and Destruct E that the guard gives",
    ),
    (
        "Commonware.RawBytes.OwnerDrops",
        "the destructors of the owners of Bytes::from_owner by type tag (Std/BytesRaw.lean): one instance, the generated ownerDrops of the crate that calls from_owner, which runs the generated destructor of each owner type that crate passes. Which owner a Bytes has is a value the Bytes holds, not a choice of rustc. A Bytes whose owner the instance does not list drops as undefined behaviour, which no theorem accepts",
    ),
];

/// The other classes whose instances generated code takes from Lean's search. Each generated
/// file names them on its first line, and its last line fails when a declaration of the file
/// takes an instance of a class of data that is neither guarded, nor of the models, nor here
/// (Core/ExtractedGuard.lean checkOpen). Each row: the Lean classes, and what their instances
/// decide there.
pub const OPEN_CLASSES: &[(&str, &str)] = &[
    (
        "Monad Alternative",
        "the monad M of the model, in which every generated body runs, and the monad and orelse of Option where a body uses them: one instance each",
    ),
    (
        "Decidable",
        "the decision of a proposition of the model, the order of sizes and indexes (Nat.decLe, Nat.decLt). Decidable of an equation is DecidableEq, which is guarded",
    ),
    (
        "HAdd Add LE LT",
        "+, <= and < of Nat in the sizes and indexes of the model",
    ),
    (
        "HAppend Append",
        "++ of lists, arrays and the text of a Repr in the terms of the models",
    ),
    (
        "BEq Std.LinearOrderPackage",
        "== of Lean on a scalar: from its canonical DecidableEq (instBEqOfDecidableEq) or from the order package of the unsigned integers of Lean's core, which is that equality",
    ),
    (
        "Inhabited",
        "the default value of a declaration that has no body Lean unfolds (an opaque or partial definition), which no proof can read",
    ),
    (
        "SizeOf Repr",
        "the size Lean derives for each data type, which only termination proofs read, and the text of a value that a derived Repr prints, which no generated body reads",
    ),
];

/// The open classes, as the generated files name them.
pub fn open_classes() -> String {
    OPEN_CLASSES
        .iter()
        .flat_map(|(names, _)| names.split_whitespace())
        .map(|n| format!(" {n}"))
        .collect()
}

/// The classes of the models, as the generated files name them.
pub fn model_classes() -> String {
    MODEL_CLASSES
        .iter()
        .flat_map(|(names, _)| names.split_whitespace())
        .map(|n| format!(" {n}"))
        .collect()
}

/// The command that starts the guard of a generated file, with the bridges, the open classes
/// and the classes of the models.
pub fn start() -> String {
    let names: String = BRIDGES.iter().map(|(n, _)| format!(" {n}")).collect();
    format!(
        "extracted_no_search{names} |{} |{}\n",
        open_classes(),
        model_classes()
    )
}

/// True for a Lean class that stands for a Rust trait (Core/ExtractedGuard.lean rustClass).
pub fn rust_class(name: &str) -> bool {
    name == "Commonware.Std.MemSize"
        || name
            .trim_start_matches('«')
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase())
}

/// The text of a generated file with every instance of a Rust class hidden right after its
/// declaration, so that no later declaration of the file finds it. An instance of a Rust
/// class without a name is an error: nothing could hide it.
pub fn hide_instances(text: &str) -> Res<String> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = String::with_capacity(text.len() + 4096);
    let mut pending: Option<String> = None;
    // The data type whose declaration the lines belong to. A DecidableEq it derives is the
    // canonical one (emit_types.rs plain_eq: Lean's = is the == that Rust derives), which the
    // guard keeps visible as a bridge.
    let mut data: Option<&str> = None;
    let mut derived: Option<String> = None;
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let starts =
            !line.is_empty() && !line.starts_with(char::is_whitespace) && !line.starts_with('|');
        if !starts && line.trim_start().starts_with("deriving ") && line.contains("DecidableEq") {
            if let Some(name) = data {
                derived = Some(derived_name(name, "DecidableEq"));
            }
        }
        if starts {
            if let Some(name) = pending.take() {
                out.push_str(&format!("attribute [-instance] {name}\n\n"));
            }
            if let Some(name) = derived.take() {
                out.push_str(&format!("attribute [extracted_bridge] {name}\n\n"));
            }
            data = ["structure ", "inductive "]
                .iter()
                .find_map(|k| line.strip_prefix(k))
                .and_then(|r| r.split_whitespace().next());
            if let Some((name, class)) = header(&lines[i..]) {
                if rust_class(&class) && !line.contains("extracted_bridge") {
                    match name {
                        Some(n) => pending = Some(n),
                        None => {
                            return Err(format!(
                                "generated instance of the Rust class {class} without a name: {line}"
                            ));
                        }
                    }
                }
            }
        }
        out.push_str(line);
        out.push('\n');
        i += 1;
    }
    if let Some(name) = pending {
        out.push_str(&format!("\nattribute [-instance] {name}\n"));
    }
    Ok(out)
}

/// The name Lean gives the instance of class that a deriving clause of the data type name makes:
/// inst{class}{last component}, in the namespace of the type.
fn derived_name(name: &str, class: &str) -> String {
    match name.rsplit_once('.') {
        Some((space, last)) => format!("{space}.inst{class}{last}"),
        None => format!("inst{class}{name}"),
    }
}

/// The name and the class of an instance declaration that starts the given lines.
fn header(lines: &[&str]) -> Option<(Option<String>, String)> {
    let first = lines[0];
    let rest = first
        .strip_prefix("@[")
        .map(|r| r.split_once(']').map_or("", |(_, t)| t.trim_start()))
        .unwrap_or(first);
    let rest = rest.strip_prefix("instance")?;
    if !rest.starts_with([' ', '(']) {
        return None;
    }
    let mut full = rest.to_string();
    for l in &lines[1..] {
        if full.contains(" where") || full.contains(":=") {
            break;
        }
        full.push(' ');
        full.push_str(l.trim());
    }
    let full = full.trim_start();
    let full = match full.strip_prefix("(priority") {
        Some(after) => after.split_once(')').map_or("", |(_, t)| t).trim_start(),
        None => full,
    };
    let full = full
        .split(" where")
        .next()
        .unwrap_or("")
        .split(":=")
        .next()
        .unwrap_or("");
    // A name may hold any character between French quotes.
    let mut name = String::new();
    let mut quoted = false;
    for c in full.chars() {
        match c {
            '\u{ab}' => quoted = true,
            '\u{bb}' => quoted = false,
            _ if !quoted && (c.is_whitespace() || "{[(:".contains(c)) => break,
            _ => {}
        }
        name.push(c);
    }
    let name = (!name.is_empty()).then_some(name);
    // The class follows the last colon outside brackets and French quotes. A head that passes
    // the instances of the class's header by position starts with @ (assemble.rs
    // dependent_head).
    let (mut depth, mut cut, mut quoted) = (0i32, 0, false);
    for (i, c) in full.char_indices() {
        match c {
            '\u{ab}' => quoted = true,
            '\u{bb}' => quoted = false,
            _ if quoted => {}
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ':' if depth == 0 => cut = i + 1,
            _ => {}
        }
    }
    let class = full[cut..]
        .trim()
        .trim_start_matches('(')
        .trim_start_matches('@')
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    Some((name, class))
}
