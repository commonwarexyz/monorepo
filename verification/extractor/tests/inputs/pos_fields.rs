// A struct whose field len has the proof-side name size (pos_fields.fields.toml): the generated
// structure, its projection, its update and visibility.txt name it size, cap keeps its name.
pub struct Buf {
    len: u8,
    cap: u8,
}

pub fn f(b: &mut Buf) -> u8 {
    b.len = b.cap;
    b.len
}
