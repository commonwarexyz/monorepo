use std::{
    env,
    io::Read as _,
    os::unix::process::ExitStatusExt as _,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

/// Run one case of the current test in a child process. The child must abort
/// with the expected diagnostic. Use a distinct name for each case in a test.
/// Call this from the test thread, and skip the test on Miri.
pub fn assert_aborts(case: &str, marker: &str, run: impl FnOnce()) {
    const CASE: &str = "COMMONWARE_ABORT_CASE";
    if let Ok(selected) = env::var(CASE) {
        if selected == case {
            run();
            std::process::exit(1);
        }
        return;
    }

    // These children abort by design. Suppress core files in the child only.
    let mut child = Command::new("/bin/sh")
        .args(["-c", r#"ulimit -c 0 && exec "$@""#, "abort-test"])
        .arg(env::current_exe().unwrap())
        .args([
            "--exact",
            thread::current().name().unwrap(),
            "--nocapture",
            "--include-ignored",
        ])
        .env(CASE, case)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = child.stderr.take().unwrap();
    let reader = thread::spawn(move || {
        let mut output = Vec::new();
        pipe.read_to_end(&mut output).unwrap();
        output
    });
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        // A descendant can keep stderr open after the child exits.
        if reader.is_finished()
            && let Some(status) = child.try_wait().unwrap()
        {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{case} timed out");
        }
        thread::sleep(Duration::from_millis(10));
    };
    let output = reader.join().unwrap();
    let stderr = String::from_utf8_lossy(&output);
    assert_eq!(status.signal(), Some(libc::SIGABRT), "{case}: {stderr}");
    assert!(stderr.contains(marker), "{case}: {stderr}");
}

#[cfg(test)]
mod tests {
    use super::assert_aborts;

    #[test]
    #[cfg_attr(miri, ignore)]
    #[should_panic(expected = "wrong marker")]
    fn rejects_wrong_message() {
        assert_aborts("wrong marker", "expected text", || {
            eprintln!("other text");
            std::process::abort();
        });
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    #[should_panic(expected = "ordinary panic")]
    fn rejects_unwind() {
        assert_aborts("ordinary panic", "panic message", || {
            panic!("panic message")
        });
    }
}
