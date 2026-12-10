// An impl method that lends a part of self is a field of the hand class AsMut. The field
// drops the self that the generated method returns after the referent and its write-back.
pub struct B {
    v: Vec<u8>,
}
impl AsMut<Vec<u8>> for B {
    fn as_mut(&mut self) -> &mut Vec<u8> {
        &mut self.v
    }
}
fn first<T: AsMut<Vec<u8>>>(t: &mut T) -> usize {
    t.as_mut().len()
}
pub fn f(b: &mut B) -> usize {
    first(b)
}
