use std::{
    ffi::OsString,
    io,
    path::Path,
    process::{Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

#[derive(Debug)]
pub struct CommandOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Run a fixed executable with an argument vector. No shell is involved.
/// Output and execution time are bounded because this helper is used by host
/// integration adapters during observation and reconciliation.
pub fn run(
    program: &Path,
    args: &[&str],
    timeout: Duration,
    max_output_bytes: usize,
) -> io::Result<CommandOutput> {
    let owned_args = args.iter().map(OsString::from).collect::<Vec<_>>();
    run_os(program, &owned_args, timeout, max_output_bytes)
}

/// Run a fixed executable with owned arguments that may contain arbitrary
/// non-NUL process arguments or environment values. No shell is involved.
pub fn run_os(
    program: &Path,
    args: &[OsString],
    timeout: Duration,
    max_output_bytes: usize,
) -> io::Result<CommandOutput> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("SYSTEMD_PAGER", "cat")
        .env("SYSTEMD_COLORS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            let output = child.wait_with_output()?;
            if output.stdout.len() > max_output_bytes || output.stderr.len() > max_output_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "host command output exceeded its configured limit",
                ));
            }
            return Ok(CommandOutput {
                status,
                stdout: output.stdout,
                stderr: output.stderr,
            });
        }

        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "host command exceeded its execution deadline",
            ));
        }

        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn runs_an_argument_vector_without_a_shell_and_bounds_output() {
        let root = std::env::temp_dir().join(format!(
            "rusty-command-runner-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let executable = root.join("echo-args");
        fs::write(&executable, "#!/bin/sh\nprintf '%s\\n' \"$1\"\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();

        let output = run(
            &executable,
            &["value with spaces; not shell syntax"],
            Duration::from_secs(2),
            1024,
        )
        .unwrap();

        assert!(output.status.success());
        assert_eq!(
            String::from_utf8(output.stdout).unwrap().trim(),
            "value with spaces; not shell syntax"
        );
        fs::remove_dir_all(root).unwrap();
    }
}
