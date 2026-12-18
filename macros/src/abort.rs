use std::{
    env,
    io::Read,
    os::unix::process::ExitStatusExt,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

/// Run one case of a test in a child process and require `SIGABRT` and `marker` on stderr.
///
/// Use [`should_abort`](crate::should_abort) for a single case. For multiple
/// cases, call this function with a distinct name per case from the test
/// thread. The child reruns the test and executes only the selected closure.
pub fn assert_aborts(case: &str, marker: &str, run: impl FnOnce()) {
    const CASE: &str = "COMMONWARE_ABORT_CASE";
    if let Ok(selected) = env::var(CASE) {
        if selected == case {
            run();
            panic!("{case} returned");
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
        String::from_utf8_lossy(&output).into_owned()
    });
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{case} timed out: {}", reader.join().unwrap());
        }
        thread::sleep(Duration::from_millis(10));
    };
    let stderr = reader.join().unwrap();
    assert_eq!(status.signal(), Some(libc::SIGABRT), "{case}: {stderr}");
    assert!(stderr.contains(marker), "{case}: {stderr}");
}
