//! Verify the application's panic strategy with a real binary. Cargo's test
//! harness uses unwinding even when the deployment profile specifies abort.
//!
//! Run with `cargo run -p commonware-runtime --profile abort --example panic_abort`.

use commonware_runtime::{Runner, Spawner, deterministic, tokio};
use std::{env, os::unix::process::ExitStatusExt, panic::catch_unwind, process::Command};

fn check<R: Runner>(runner: R)
where
    R::Context: Spawner,
{
    runner.start(|context| async move {
        let caught = context.spawn(|_| async {
            catch_unwind(|| panic!("application panic inside local catch")).is_err()
        });
        let _ = caught.await;
    });
}

fn main() {
    match env::args().nth(1).as_deref() {
        Some("deterministic") => check(deterministic::Runner::default()),
        Some("tokio") => check(tokio::Runner::default()),
        #[cfg(target_os = "linux")]
        Some("iouring") => check(commonware_runtime::iouring::Runner::default()),
        Some(other) => panic!("unknown runner {other}"),
        None => {
            for runner in [
                "deterministic",
                "tokio",
                #[cfg(target_os = "linux")]
                "iouring",
            ] {
                let output = Command::new(env::current_exe().unwrap())
                    .arg(runner)
                    .output()
                    .unwrap();
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert_eq!(
                    output.status.signal(),
                    Some(libc::SIGABRT),
                    "{runner}: {stderr}"
                );
                assert!(
                    stderr.contains("application panic inside local catch"),
                    "{runner}: {stderr}"
                );
            }
        }
    }
}
