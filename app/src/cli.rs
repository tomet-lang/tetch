//! Command-line argument definitions for `tetch`.

use std::num::NonZeroUsize;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// Top-level CLI for `tetch`.
#[derive(Debug, Parser)]
#[command(
    name = "tetch",
    version,
    about = "Execute and verify `$cache.command(...)` entries for Tomet"
)]
pub struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Supported `tetch` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Verify cache consistency and input freshness without executing commands.
    Check(CheckArgs),
    /// Execute missing or stale approved commands and update `.cache.ctmt` files.
    Sync(SyncArgs),
    /// Remove orphaned `.cache.ctmt` files no longer referenced by any document.
    Clean(CleanArgs),
    /// List all referenced `$cache.command(...)` entries and orphaned cache files.
    List(ListArgs),
    /// Approve commands in the machine-local trust database (`trust.json`).
    Allow(TrustArgs),
    /// Deny commands in the machine-local trust database (`trust.json`).
    Deny(TrustArgs),
    /// Reset commands to untrusted in the machine-local trust database (`trust.json`).
    Untrust(TrustArgs),
}

/// Arguments for `tetch check`.
#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Path inside the target vault (defaults to `.`).
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Emit machine-readable JSON to stdout.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `tetch sync`.
#[derive(Debug, Args)]
pub struct SyncArgs {
    /// Path inside the target vault (defaults to `.`).
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Re-execute all matching commands even if already up to date or corrupt.
    #[arg(long)]
    pub force: bool,
    /// Restrict syncing to commands matching an exact key or hash prefix.
    #[arg(long, value_name = "KEY|HASH")]
    pub only: Option<String>,
    /// Show the execution plan without running commands or writing cache files.
    #[arg(long)]
    pub dry_run: bool,
    /// Bypass the machine-local trust check (intended for controlled CI environments).
    #[arg(long)]
    pub allow_all: bool,
    /// Maximum parallel jobs when no GNU jobserver is inherited.
    #[arg(short = 'j', long = "jobs", value_name = "N")]
    pub jobs: Option<NonZeroUsize>,
    /// Emit machine-readable JSON to stdout.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `tetch clean`.
#[derive(Debug, Args)]
pub struct CleanArgs {
    /// Path inside the target vault (defaults to `.`).
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// List orphaned cache files without deleting them.
    #[arg(long)]
    pub dry_run: bool,
    /// Emit machine-readable JSON to stdout.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `tetch list`.
#[derive(Debug, Args)]
pub struct ListArgs {
    /// Path inside the target vault (defaults to `.`).
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Emit machine-readable JSON to stdout.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `tetch allow`, `tetch deny`, and `tetch untrust`.
#[derive(Debug, Args)]
pub struct TrustArgs {
    /// Path inside the target vault (defaults to `.`).
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Restrict update to commands matching an exact key or hash prefix.
    #[arg(long, value_name = "KEY|HASH")]
    pub only: Option<String>,
    /// Emit machine-readable JSON to stdout.
    #[arg(long)]
    pub json: bool,
}
