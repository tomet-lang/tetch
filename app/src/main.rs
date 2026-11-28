//! =[ tetch-cli ]
//!
//! Layer 2 CLI binary (`tetch`) for executing and verifying Tomet
//! `$cache.command(...)` entries.
//!
//! `tetch-cli` never spawns external processes directly (`std::process::Command`
//! is confined exclusively to `tetch-exec` at Layer 0).

mod cli;
mod format;

use std::collections::BTreeSet;
use std::process::ExitCode;

use clap::Parser;
use cli::{CheckArgs, CleanArgs, Cli, Command, ListArgs, SyncArgs, TrustArgs};
use tetch_core::{CoreError, SyncOptions, TrustDb, TrustState};

const EXIT_DRIFT_OR_FAILED: u8 = 1;
const EXIT_TOOL_ERROR: u8 = 2;
const EXIT_UNTRUSTED: u8 = 126;

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Command::Check(args) => run_check(&args),
        Command::Sync(args) => run_sync(&args),
        Command::Clean(args) => run_clean(&args),
        Command::List(args) => run_list(&args),
        Command::Allow(args) => run_trust(&args, TrustState::Allowed),
        Command::Deny(args) => run_trust(&args, TrustState::Denied),
        Command::Untrust(args) => run_trust(&args, TrustState::Untrusted),
    }
}

fn run_check(args: &CheckArgs) -> ExitCode {
    let report = match tetch_core::check(&args.path) {
        Ok(report) => report,
        Err(err) => return tool_error(err),
    };

    if let Err(err) = format::print_check(&report, args.json) {
        return tool_error(err);
    }

    if report.is_clean() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_DRIFT_OR_FAILED)
    }
}

fn run_sync(args: &SyncArgs) -> ExitCode {
    let jobs = args.jobs.map(std::num::NonZeroUsize::get);

    // SAFETY: Called once in `main` before any worker threads are spawned.
    if let Err(err) = unsafe { tetch_exec::init_jobserver(jobs) } {
        eprintln!("tetch: failed to initialize jobserver: {err}");
        return ExitCode::from(EXIT_TOOL_ERROR);
    }

    let options = SyncOptions {
        force: args.force,
        only: args.only.clone(),
        dry_run: args.dry_run,
        allow_all: args.allow_all,
        jobs,
    };

    match tetch_core::sync(&args.path, options) {
        Ok(report) => {
            if let Err(err) = format::print_sync(&report, args.json) {
                return tool_error(err);
            }
            ExitCode::SUCCESS
        }
        Err(CoreError::Untrusted(list)) => {
            if let Err(err) = format::print_untrusted(&list, &args.path, args.json) {
                return tool_error(err);
            }
            ExitCode::from(EXIT_UNTRUSTED)
        }
        Err(CoreError::CommandFailed(failures)) => {
            if let Err(err) = format::print_command_failures(&failures, args.json) {
                return tool_error(err);
            }
            ExitCode::from(EXIT_DRIFT_OR_FAILED)
        }
        Err(err) => tool_error(err),
    }
}

fn run_clean(args: &CleanArgs) -> ExitCode {
    let report = match tetch_core::clean(&args.path, args.dry_run) {
        Ok(report) => report,
        Err(err) => return tool_error(err),
    };

    if let Err(err) = format::print_clean(&report, args.json) {
        return tool_error(err);
    }

    ExitCode::SUCCESS
}

fn run_list(args: &ListArgs) -> ExitCode {
    let report = match tetch_core::list(&args.path) {
        Ok(report) => report,
        Err(err) => return tool_error(err),
    };

    if let Err(err) = format::print_list(&report, args.json) {
        return tool_error(err);
    }

    ExitCode::SUCCESS
}

fn run_trust(args: &TrustArgs, state: TrustState) -> ExitCode {
    let ctx = match tetch_core::collect_vault(&args.path) {
        Ok(ctx) => ctx,
        Err(err) => return tool_error(err),
    };

    let matched: Vec<_> = ctx
        .commands
        .iter()
        .filter(|target| match args.only.as_deref() {
            Some(filter) => target.key == filter || target.hash.starts_with(filter),
            None => true,
        })
        .collect();

    if let Some(filter) = args.only.as_deref()
        && matched.is_empty()
    {
        eprintln!("tetch: no $cache.command matched `{filter}`");
        return ExitCode::from(EXIT_TOOL_ERROR);
    }

    let mut db = match TrustDb::load() {
        Ok(db) => db,
        Err(err) => return tool_error(err),
    };

    let mut seen = BTreeSet::new();
    let mut updated = Vec::new();
    for target in matched {
        if seen.insert(target.key.clone()) {
            db.set_state(&ctx.vault_root, &target.key, state);
            updated.push(target.key.clone());
        }
    }

    if let Err(err) = db.save() {
        return tool_error(err);
    }

    if let Err(err) = format::print_trust_update(&ctx.vault_root, state, &updated, args.json) {
        return tool_error(err);
    }

    ExitCode::SUCCESS
}

fn tool_error(err: impl std::fmt::Display) -> ExitCode {
    eprintln!("tetch: {err}");
    ExitCode::from(EXIT_TOOL_ERROR)
}
