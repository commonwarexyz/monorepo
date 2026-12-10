// A box unsized to Box<dyn Debug> owns its value, whose drop the record of a borrow would not
// run: only a shared reference unsized to &dyn Debug is a record of its fmt.
use std::fmt::Debug;

pub fn f(x: u8) -> String {
    let d: Box<dyn Debug> = Box::new(x);
    format!("{:?}", d)
}
