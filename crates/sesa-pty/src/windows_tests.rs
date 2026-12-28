//! Tests of the Windows backend. The ConPTY tests need no console of their own: they allocate a
//! pseudo console and, for the end-to-end run, start `examples/pty_runner` inside it. They are
//! skipped with a message if the system has no usable ConPTY (old wine). Wine does not point the
//! standard handles of the child at the pseudo console (Windows does), so the commands here write
//! to `CONOUT$`; that the standard handles are wired up is only verified on real Windows.

use std::time::Instant;

use super::*;

const WAIT: Duration = Duration::from_secs(30);

fn command(argv: &[&str]) -> PtyCommand {
    PtyCommand {
        argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        ..PtyCommand::default()
    }
}

/// Spawns on a pseudo console, or `None` if this system has none.
fn spawn(cmd: &PtyCommand) -> Option<Session> {
    match Session::spawn(cmd, (120, 30)) {
        Ok(s) => Some(s),
        Err(PtyError::Io(e)) if e.to_string().contains("pseudo console") => {
            eprintln!("skipped: ConPTY unavailable: {e}");
            None
        }
        Err(e) => panic!("{e:?}"),
    }
}

/// Waits for the end of the session, collecting its output.
fn finish(s: Session) -> (u32, String) {
    let Session {
        job,
        process,
        input,
        output,
        console,
    } = s;
    let mut rx = read_output(output);
    let mut exited = watch_exit(process);
    let mut all = Vec::new();
    let t = Instant::now();
    let code = loop {
        while let Ok(c) = rx.try_recv() {
            all.extend(c);
        }
        if let Ok(c) = exited.try_recv() {
            break c.unwrap();
        }
        assert!(
            t.elapsed() < WAIT,
            "hangs: {}",
            String::from_utf8_lossy(&all)
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let closer = std::thread::spawn(move || drop(console));
    while let Some(c) = rx.blocking_recv() {
        all.extend(c);
    }
    closer.join().unwrap();
    drop((input, job));
    (code, String::from_utf8_lossy(&all).into_owned())
}

#[test]
fn exit_codes() {
    assert_eq!(exit_code(0), 0);
    assert_eq!(exit_code(7), 7);
    assert_eq!(exit_code(256), 1);
    assert_eq!(exit_code(STATUS_CONTROL_C_EXIT), 130);
}

#[test]
fn job_objects_end_their_processes() {
    let job = Job::new().unwrap();
    let mut child = std::process::Command::new("cmd")
        .args(["/c", "ping -n 30 127.0.0.1 >nul"])
        .spawn()
        .unwrap();
    // SAFETY: two valid handles (the child stays owned by std).
    check(unsafe { AssignProcessToJobObject(job.0.as_raw_handle(), child.as_raw_handle()) })
        .unwrap();
    let t = Instant::now();
    drop(job);
    child.wait().unwrap();
    assert!(t.elapsed() < Duration::from_secs(20));
}

#[test]
fn program_resolution_skips_the_current_directory() {
    let path = std::env::var("PATH").unwrap();
    let cmd = resolve("cmd", Some(&path), None).unwrap();
    assert!(cmd.is_absolute() && cmd.is_file());
    let e = resolve("cmd", Some("."), None).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NotFound);
}

#[test]
fn spawn_failure_is_not_found() {
    let e = Session::spawn(&command(&["sesa-no-such-program"]), (80, 24))
        .err()
        .unwrap();
    assert_eq!(e.spawn_exit_code(), Some(127), "{e:?}");
}

#[test]
fn conpty_output_environment_and_exit_code() {
    let mut cmd = command(&["cmd", "/c", "echo value=%SESA_PTY_TEST%>CONOUT$& exit 7"]);
    cmd.env = vec![("SESA_PTY_TEST".into(), "dummy-value".into())];
    let Some(s) = spawn(&cmd) else { return };
    let (code, out) = finish(s);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("value=dummy-value"), "{out}");
}

/// `examples/pty_runner` with the given environment, running `line` in `cmd.exe`.
fn runner(line: &str, env: &[(&str, &str)]) -> PtyCommand {
    // Searched upwards: the depth of the test binary depends on the Cargo version.
    let me = std::env::current_exe().unwrap();
    let exe = me
        .ancestors()
        .map(|d| d.join(r"examples\pty_runner.exe"))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("example not built (searched above {})", me.display()));
    let mut cmd = command(&[exe.to_str().unwrap(), "cmd", "/c", line]);
    cmd.env = std::iter::once(&("PTY_RUNNER_CONSOLE", "1"))
        .chain(env)
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    cmd
}

#[test]
fn conpty_end_to_end_masks_output() {
    let Some(s) = spawn(&runner("echo %DB_PASS%>CONOUT$& exit 7", &[])) else {
        return;
    };
    let (code, out) = finish(s);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("<concealed by sesa>"), "{out}");
    assert!(!out.contains("dummy-pty-secret-123"), "{out}");
    assert!(out.contains("RESULT code=7 timed_out=false"), "{out}");
}

#[test]
fn conpty_end_to_end_timeout_ends_the_job() {
    let cmd = runner(
        "ping -n 60 127.0.0.1 >nul",
        &[("PTY_RUNNER_TIMEOUT_MS", "500")],
    );
    let Some(s) = spawn(&cmd) else { return };
    let (code, out) = finish(s);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("RESULT code=137 timed_out=true"), "{out}");
}

/// Arguments survive the command line unchanged, quoted or not: backslashes, both quotes and the
/// wildcards. (How Git Bash reads them is only verified on real Windows.)
#[test]
fn arguments_round_trip_through_the_command_line() {
    use std::os::windows::process::CommandExt;
    const NAME: &str = "windows::tests::arguments_round_trip_through_the_command_line";
    const ARGS: &[&str] = &[r"a\\b", r#"\""#, r#"say "x""#, "it's", "*.?", r"end\", ""];
    if std::env::var_os("SESA_PTY_ECHO_ARGS").is_some() {
        let got: Vec<String> = std::env::args().skip(4).collect();
        assert_eq!(got, ARGS);
        return;
    }
    for quote_all in [false, true] {
        let mut argv = vec!["x".to_owned(), "--exact".to_owned(), NAME.to_owned()];
        argv.push("--".to_owned());
        argv.extend(ARGS.iter().map(|a| (*a).to_owned()));
        let line = crate::cmdline::command_line(&argv, quote_all).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .raw_arg(line.strip_prefix("x ").unwrap())
            .env("SESA_PTY_ECHO_ARGS", "1")
            .status()
            .unwrap();
        assert!(status.success(), "quote_all = {quote_all}");
    }
}
