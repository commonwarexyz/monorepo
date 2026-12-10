// A &mut parameter stands for its referent. Pointing it at another place would make the
// later write land in the wrong argument.
pub fn f<'a>(mut a: &'a mut u64, b: &'a mut u64) {
    a = b;
    *a = 5;
}
