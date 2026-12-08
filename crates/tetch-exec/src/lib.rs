//! =[ tetch-exec ]
//!
//! Layer 0: the **only** crate in `tetch` that spawns external processes.
//!
//! All shell command execution (`$cache.command(...)`) and running commands in
//! parallel within the GNU jobserver budget live here, so upper layers
//! (`tetch-core`, `tetch-cli`) never invoke `std::process::Command` directly.
//!
//! =[ Execution contract ]
//!
//! - Commands run via the platform shell (`sh -c <command>` on Unix,
//!   `cmd /C <command>` on Windows) with `current_dir` fixed to the vault root.
//! - Non-zero exit codes return [`ExecError::NonZero`] and must never be
//!   written to cache.
//! - Standard output must be valid UTF-8; trailing `\r` and `\n` characters
//!   are stripped via [`str::trim_end_matches`].
//! - Parallel batches run within the process-wide jobserver budget of
//!   `jobserver_pool`: the jobserver inherited from `sisho` or `make`, or one
//!   of the process's own.

use std::fmt;
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::process::Command;

/// Captured output of a successfully executed shell command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// UTF-8 standard output with trailing `\r` and `\n` characters removed.
    pub stdout: String,
    /// Lossy UTF-8 standard error captured from the command.
    pub stderr: String,
}

/// Failure during external command execution or parallel scheduling.
#[derive(Debug)]
pub enum ExecError {
    /// The shell process could not be spawned.
    Spawn {
        /// Command string passed to the shell.
        command: String,
        /// Underlying OS error.
        source: io::Error,
    },
    /// The command exited with a non-zero status or was terminated by a signal.
    NonZero {
        /// Command string passed to the shell.
        command: String,
        /// Exit code, or `None` if terminated by a signal.
        status: Option<i32>,
        /// Captured standard error (lossy UTF-8).
        stderr: String,
    },
    /// Standard output was not valid UTF-8.
    InvalidUtf8 {
        /// Command string passed to the shell.
        command: String,
        /// UTF-8 decoding error.
        source: std::string::FromUtf8Error,
    },
    /// An item panicked during parallel execution.
    ThreadPanicked,
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn { command, source } => {
                write!(f, "failed to spawn command `{command}`: {source}")
            }
            Self::NonZero {
                command,
                status,
                stderr,
            } => {
                match status {
                    Some(code) => write!(f, "command `{command}` failed with exit code {code}")?,
                    None => write!(f, "command `{command}` terminated by signal")?,
                }
                let trimmed = stderr.trim();
                if !trimmed.is_empty() {
                    write!(f, ": {trimmed}")?;
                }
                Ok(())
            }
            Self::InvalidUtf8 { command, source } => {
                write!(
                    f,
                    "command `{command}` produced non-UTF-8 standard output: {source}"
                )
            }
            Self::ThreadPanicked => f.write_str("an item panicked during parallel execution"),
        }
    }
}

impl std::error::Error for ExecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Spawn { source, .. } => Some(source),
            Self::InvalidUtf8 { source, .. } => Some(source),
            Self::NonZero { .. } | Self::ThreadPanicked => None,
        }
    }
}

/// Sets up the process-wide jobserver budget (`jobserver_pool`) from the jobserver
/// inherited through the environment (`MAKEFLAGS` / `CARGO_MAKEFLAGS`), or, when
/// none is inherited, one of the process's own allowing `jobs` commands at once
/// (available CPU parallelism by default).
///
/// # Safety
///
/// Must be called at most once early in process startup (typically from `main`)
/// before background threads or file descriptors could collide with inherited
/// jobserver pipes.
pub unsafe fn init_jobserver(jobs: Option<usize>) -> io::Result<()> {
    unsafe { jobserver_pool::init_from_env(jobs.map(|j| j.max(1))) }
}

/// Executes `command` in a platform shell with `current_dir` fixed to `vault_root`.
///
/// - On Unix, executes `sh -c <command>`.
/// - On Windows, executes `cmd /C <command>`.
/// - The child command inherits the process-wide jobserver.
/// - On exit code `0`, decodes stdout as strict UTF-8 and strips all trailing
///   `\r` and `\n` characters (`trim_end_matches(['\r', '\n'])`).
/// - On any non-zero exit status (or signal termination), returns
///   [`ExecError::NonZero`].
pub fn run_command(vault_root: &Path, command: &str) -> Result<CommandOutput, ExecError> {
    let mut cmd = shell_command(command);
    cmd.current_dir(vault_root);
    jobserver_pool::configure(&mut cmd);

    let output = cmd.output().map_err(|source| ExecError::Spawn {
        command: command.to_string(),
        source,
    })?;

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        return Err(ExecError::NonZero {
            command: command.to_string(),
            status: output.status.code(),
            stderr,
        });
    }

    let raw_stdout = String::from_utf8(output.stdout).map_err(|source| ExecError::InvalidUtf8 {
        command: command.to_string(),
        source,
    })?;
    let stdout = raw_stdout.trim_end_matches(['\r', '\n']).to_string();

    Ok(CommandOutput { stdout, stderr })
}

#[cfg(unix)]
fn shell_command(command: &str) -> Command {
    let mut cmd = Command::new("sh");
    cmd.arg("-c").arg(command);
    cmd
}

#[cfg(windows)]
fn shell_command(command: &str) -> Command {
    let mut cmd = Command::new("cmd");
    cmd.arg("/C").arg(command);
    cmd
}

/// Executes `f` over every item in `items` in parallel within the process-wide
/// jobserver budget (`jobserver_pool::map`).
///
/// Results are returned in the exact order of `items`. If `f` panics, no further
/// item is started and the panic is reported as [`ExecError::ThreadPanicked`].
pub fn run_parallel<T, R, F>(items: Vec<T>, f: F) -> Result<Vec<R>, ExecError>
where
    T: Send,
    R: Send,
    F: Fn(T) -> R + Sync,
{
    panic::catch_unwind(AssertUnwindSafe(|| jobserver_pool::map(items, f)))
        .map_err(|_| ExecError::ThreadPanicked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "tetch_exec_{tag}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let dir = std::env::temp_dir().join(unique);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn run_command_succeeds_and_strips_trailing_newlines() {
        let dir = TempDir::new("newlines");

        let out = run_command(&dir.0, "printf 'hello world\\n'").unwrap();
        assert_eq!(out.stdout, "hello world");

        let crlf = run_command(&dir.0, "printf 'line1\\r\\nline2\\r\\n\\n'").unwrap();
        assert_eq!(crlf.stdout, "line1\r\nline2");

        let bare = run_command(&dir.0, "printf 'no-newline'").unwrap();
        assert_eq!(bare.stdout, "no-newline");
    }

    #[test]
    fn run_command_uses_vault_root_as_cwd() {
        let dir = TempDir::new("cwd");
        fs::write(dir.0.join("marker.txt"), "vault-content\n").unwrap();

        let out = run_command(&dir.0, "cat marker.txt").unwrap();
        assert_eq!(out.stdout, "vault-content");
    }

    #[test]
    fn run_command_supports_pipes_and_redirects() {
        let dir = TempDir::new("pipes");
        fs::write(dir.0.join("items.txt"), "alpha\nbeta\ngamma\n").unwrap();

        let out = run_command(&dir.0, "grep -c . < items.txt").unwrap();
        assert_eq!(out.stdout, "3");
    }

    #[test]
    fn run_command_returns_error_on_nonzero_exit() {
        let dir = TempDir::new("nonzero");

        let err = run_command(&dir.0, "echo 'boom' >&2; exit 42").unwrap_err();
        match err {
            ExecError::NonZero { status, stderr, .. } => {
                assert_eq!(status, Some(42));
                assert!(stderr.contains("boom"), "stderr was: {stderr:?}");
            }
            other => panic!("unexpected error variant: {other:?}"),
        }
    }

    #[test]
    fn run_command_rejects_invalid_utf8_stdout() {
        let dir = TempDir::new("utf8");

        let err = run_command(&dir.0, "printf '\\377\\376'").unwrap_err();
        assert!(matches!(err, ExecError::InvalidUtf8 { .. }));
    }

    #[test]
    fn run_parallel_returns_results_in_the_order_of_the_items() {
        let items: Vec<u64> = (0..8).collect();

        let results = run_parallel(items, |n| {
            std::thread::sleep(Duration::from_millis((8 - n) * 3));
            n * 10
        })
        .unwrap();

        assert_eq!(results, vec![0, 10, 20, 30, 40, 50, 60, 70]);
    }

    #[test]
    fn a_panicking_item_is_reported_as_an_error() {
        let err = run_parallel(vec![1, 2, 3], |n| {
            if n == 2 {
                panic!("item 2 failed");
            }
            n
        })
        .unwrap_err();

        assert!(matches!(err, ExecError::ThreadPanicked));
    }
}
