//! Structured error types for `tetch-core`.

use std::fmt;
use std::io;
use std::path::PathBuf;

use crate::ops::{CommandFailure, UntrustedCommand};

/// Errors returned by `tetch-core` operations.
#[derive(Debug)]
pub enum CoreError {
    /// The target path passed to an operation does not exist.
    PathNotFound(PathBuf),
    /// A filesystem I/O operation failed.
    Io {
        /// Path involved in the failed operation.
        path: PathBuf,
        /// Underlying OS error.
        source: io::Error,
    },
    /// A `.tmt` or `.ctmt` file failed to parse.
    Parse {
        /// File path that failed to parse.
        path: PathBuf,
        /// Parser error message.
        message: String,
    },
    /// Invalid or missing `::cache(...)` configuration for `$cache.command(...)`.
    Config(String),
    /// An `inputs` path escapes the vault root or is invalid.
    InvalidInputPath {
        /// Raw input path string from `$cache.command(..., inputs: (...))`.
        input: String,
        /// Explanation of why the path was rejected.
        reason: String,
    },
    /// A declared input file could not be read when syncing.
    MissingInput {
        /// Vault-relative input path.
        input: String,
        /// Resolved filesystem path.
        path: PathBuf,
        /// Underlying OS error.
        source: io::Error,
    },
    /// Reading or writing the machine-local trust database failed.
    TrustIo {
        /// Path to `trust.json`.
        path: PathBuf,
        /// Underlying OS error.
        source: io::Error,
    },
    /// Existing `trust.json` is malformed JSON.
    TrustParse {
        /// Path to `trust.json`.
        path: PathBuf,
        /// JSON deserialization error.
        source: serde_json::Error,
    },
    /// No trust database path could be determined from environment variables or OS directories.
    TrustPathUnavailable,
    /// One or more commands targeted by `sync` are untrusted or denied.
    Untrusted(Vec<UntrustedCommand>),
    /// One or more commands failed during `sync`.
    CommandFailed(Vec<CommandFailure>),
    /// Parallel task scheduling failed in `tetch-exec`.
    Parallel(tetch_exec::ExecError),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PathNotFound(path) => {
                write!(f, "path does not exist: {}", path.display())
            }
            Self::Io { path, source } => {
                write!(f, "I/O error at {}: {source}", path.display())
            }
            Self::Parse { path, message } => {
                write!(f, "failed to parse {}: {message}", path.display())
            }
            Self::Config(msg) => write!(f, "cache configuration error: {msg}"),
            Self::InvalidInputPath { input, reason } => {
                write!(f, "invalid cache input path `{input}`: {reason}")
            }
            Self::MissingInput {
                input,
                path,
                source,
            } => {
                write!(
                    f,
                    "cannot read cache input `{input}` ({}): {source}",
                    path.display()
                )
            }
            Self::TrustIo { path, source } => {
                write!(f, "trust database I/O error at {}: {source}", path.display())
            }
            Self::TrustParse { path, source } => {
                write!(f, "failed to parse trust database {}: {source}", path.display())
            }
            Self::TrustPathUnavailable => f.write_str(
                "cannot determine trust database path (neither TETCH_DATA_DIR, XDG_DATA_HOME, nor HOME is set)",
            ),
            Self::Untrusted(cmds) => {
                write!(f, "{} command(s) are not trusted", cmds.len())?;
                if let Some(first) = cmds.first() {
                    write!(f, " (first: `{}` [{}])", first.key, first.trust)?;
                }
                Ok(())
            }
            Self::CommandFailed(failures) => {
                write!(f, "{} command(s) failed", failures.len())?;
                if let Some(first) = failures.first() {
                    write!(f, ": {}", first.error)?;
                }
                Ok(())
            }
            Self::Parallel(err) => write!(f, "parallel execution error: {err}"),
        }
    }
}

impl std::error::Error for CoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. }
            | Self::MissingInput { source, .. }
            | Self::TrustIo { source, .. } => Some(source),
            Self::TrustParse { source, .. } => Some(source),
            Self::Parallel(err) => Some(err),
            Self::PathNotFound(_)
            | Self::Parse { .. }
            | Self::Config(_)
            | Self::InvalidInputPath { .. }
            | Self::TrustPathUnavailable
            | Self::Untrusted(_)
            | Self::CommandFailed(_) => None,
        }
    }
}
