use std::{
    ffi::OsString,
    io::{self, Read},
    path::Path,
    process::{Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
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
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("host command stdout pipe was not created"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("host command stderr pipe was not created"))?;
    let output_limit_exceeded = Arc::new(AtomicBool::new(false));
    let stdout_reader =
        spawn_bounded_reader(stdout, max_output_bytes, Arc::clone(&output_limit_exceeded));
    let stderr_reader =
        spawn_bounded_reader(stderr, max_output_bytes, Arc::clone(&output_limit_exceeded));

    let deadline = Instant::now() + timeout;
    let status = loop {
        if output_limit_exceeded.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = join_reader(stdout_reader);
            let _ = join_reader(stderr_reader);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "host command output exceeded its configured limit",
            ));
        }

        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = join_reader(stdout_reader);
                let _ = join_reader(stderr_reader);
                return Err(error);
            }
        }

        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = join_reader(stdout_reader);
            let _ = join_reader(stderr_reader);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "host command exceeded its execution deadline",
            ));
        }

        thread::sleep(Duration::from_millis(10));
    };

    let stdout = join_reader(stdout_reader)?;
    let stderr = join_reader(stderr_reader)?;
    Ok(CommandOutput {
        status,
        stdout,
        stderr,
    })
}

fn spawn_bounded_reader<R>(
    mut reader: R,
    max_output_bytes: usize,
    output_limit_exceeded: Arc<AtomicBool>,
) -> JoinHandle<io::Result<Vec<u8>>>
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let mut output = Vec::with_capacity(max_output_bytes.min(8 * 1024));
        let mut buffer = [0_u8; 8 * 1024];
        loop {
            let remaining = max_output_bytes.saturating_sub(output.len());
            let read_limit = remaining.saturating_add(1).min(buffer.len());
            let read = reader.read(&mut buffer[..read_limit])?;
            if read == 0 {
                break;
            }
            if read > remaining {
                output_limit_exceeded.store(true, Ordering::Release);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "host command output exceeded its configured limit",
                ));
            }
            output.extend_from_slice(&buffer[..read]);
        }
        Ok(output)
    })
}

fn join_reader(reader: JoinHandle<io::Result<Vec<u8>>>) -> io::Result<Vec<u8>> {
    reader
        .join()
        .map_err(|_| io::Error::other("host command output reader panicked"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn rejects_output_above_the_configured_limit_while_streaming() {
        let error = run(
            Path::new("/usr/bin/yes"),
            &[],
            Duration::from_secs(2),
            128,
        )
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("output exceeded"));
    }

    #[test]
    fn terminates_a_command_that_exceeds_its_deadline() {
        let error = run(
            Path::new("/usr/bin/sleep"),
            &["2"],
            Duration::from_millis(50),
            128,
        )
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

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
