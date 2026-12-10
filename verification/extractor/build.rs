//! Links the driver against the toolchain's rustc libraries at run time.

use std::process::Command;

fn main() {
    // The driver loads librustc_driver from the sysroot of the compiler that builds it.
    let rustc = std::env::var("RUSTC").expect("cargo sets RUSTC");
    let out = Command::new(rustc)
        .args(["--print", "sysroot"])
        .output()
        .expect("rustc --print sysroot");
    let sysroot = String::from_utf8(out.stdout).expect("utf8 sysroot");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{}/lib", sysroot.trim());
    println!("cargo:rerun-if-changed=build.rs");
}
