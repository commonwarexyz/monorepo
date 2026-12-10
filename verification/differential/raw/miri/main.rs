//! Runs one case of raw/programs.rs: the words of a line of raw.txt before " = ", given as the
//! arguments. Prints "result " and the result as the line has it after " = ". raw/miri.py runs
//! this under Miri and reads the verdict from what Miri prints.

#[allow(clippy::all, unused_unsafe, dead_code)]
#[path = "../programs.rs"]
mod programs;

#[path = "../eval.rs"]
mod eval;

fn main() {
    // A panic of a program is a result, which eval renders.
    std::panic::set_hook(Box::new(|_| {}));
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let Some((name, rest)) = words.split_first() else {
        eprintln!("usage: raw-miri <program> <arguments>");
        std::process::exit(2);
    };
    match eval::eval(name, rest) {
        Some(r) => println!("result {r}"),
        None => {
            eprintln!("no case: {}", words.join(" "));
            std::process::exit(2);
        }
    }
}
