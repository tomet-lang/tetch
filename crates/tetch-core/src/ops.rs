//! High-level operations: [`check`], [`list`], [`sync`], and [`clean`].

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::CoreError;
use crate::collect::{CommandSite, CommandTarget, collect_vault};
use crate::state::{
    EntryStatus, OrphanEntry, find_orphans, hash_input_file, inspect_entry, write_cache_entry,
};
use crate::trust::{TrustDb, TrustState};

/// Summary counts of cache entries in a [`CheckReport`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct CheckCounts {
    /// Entries that are up to date.
    pub ok: usize,
    /// Entries with no cache file on disk.
    pub missing: usize,
    /// Entries whose inputs changed or are missing.
    pub stale: usize,
    /// Entries whose cache file failed parsing or key verification.
    pub corrupt: usize,
    /// Unreferenced `.cache.ctmt` files found in cache directories.
    pub orphaned: usize,
}

/// Per-command status entry included in [`CheckReport`] and [`SyncReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommandEntryReport {
    /// Command string (cache key).
    pub key: String,
    /// SHA-256 hex digest of `key`.
    pub hash: String,
    /// Whether this entry targets the local cache (`local: true`).
    pub local: bool,
    /// Path to the `.cache.ctmt` file.
    pub cache_path: PathBuf,
    /// Declared input paths.
    pub inputs: Vec<String>,
    /// Document locations referencing this command.
    pub sites: Vec<CommandSite>,
    /// Current validation status.
    pub status: EntryStatus,
}

/// Output of [`check`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckReport {
    /// Discovered vault root directory.
    pub vault_root: PathBuf,
    /// Status of every referenced `$cache.command(...)` entry in scope.
    pub entries: Vec<CommandEntryReport>,
    /// Unreferenced `.cache.ctmt` files in enabled cache directories.
    pub orphaned: Vec<OrphanEntry>,
    /// Aggregated status counts.
    pub counts: CheckCounts,
}

impl CheckReport {
    /// Returns `true` when there are no missing, stale, corrupt, or orphaned entries.
    pub fn is_clean(&self) -> bool {
        self.counts.missing == 0
            && self.counts.stale == 0
            && self.counts.corrupt == 0
            && self.counts.orphaned == 0
    }
}

/// Per-command entry included in [`ListReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListEntry {
    /// Command string (cache key).
    pub key: String,
    /// SHA-256 hex digest of `key`.
    pub hash: String,
    /// Whether this entry targets the local cache (`local: true`).
    pub local: bool,
    /// Path to the `.cache.ctmt` file.
    pub cache_path: PathBuf,
    /// Declared input paths.
    pub inputs: Vec<String>,
    /// Document locations referencing this command.
    pub sites: Vec<CommandSite>,
    /// Current validation status.
    pub status: EntryStatus,
    /// Machine-local trust state for `(vault_root, key)`.
    pub trust: TrustState,
}

/// Output of [`list`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListReport {
    /// Discovered vault root directory.
    pub vault_root: PathBuf,
    /// All referenced `$cache.command(...)` entries with cache and trust status.
    pub entries: Vec<ListEntry>,
    /// Unreferenced `.cache.ctmt` files in enabled cache directories.
    pub orphaned: Vec<OrphanEntry>,
}

/// Options controlling [`sync`].
#[derive(Debug, Clone, Default)]
pub struct SyncOptions {
    /// Re-execute all matching commands even if their cache entry is `Ok` or `Corrupt`.
    pub force: bool,
    /// Restrict syncing to commands whose key equals `only` or whose hash starts with `only`.
    pub only: Option<String>,
    /// Compute the execution plan without running commands or writing cache files.
    pub dry_run: bool,
    /// Bypass the machine-local trust check (intended for controlled CI environments).
    pub allow_all: bool,
    /// Optional concurrency ceiling when no external GNU jobserver is inherited.
    pub jobs: Option<usize>,
}

/// A command rejected by [`sync`] because it is untrusted or denied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UntrustedCommand {
    /// Command string (cache key).
    pub key: String,
    /// SHA-256 hex digest of `key`.
    pub hash: String,
    /// Whether this entry targets the local cache (`local: true`).
    pub local: bool,
    /// Current trust state (`Untrusted` or `Denied`).
    pub trust: TrustState,
}

/// A command scheduled for execution in [`SyncReport`] (populated on `dry_run`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedCommand {
    /// Command string (cache key).
    pub key: String,
    /// SHA-256 hex digest of `key`.
    pub hash: String,
    /// Whether this entry targets the local cache (`local: true`).
    pub local: bool,
    /// Target `.cache.ctmt` path.
    pub cache_path: PathBuf,
    /// Current status before syncing.
    pub status: EntryStatus,
    /// Current trust state (`Allowed` when `--allow-all` is not used).
    pub trust: TrustState,
}

/// A command whose cache entry was updated by [`sync`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SyncedCommand {
    /// Command string (cache key).
    pub key: String,
    /// SHA-256 hex digest of `key`.
    pub hash: String,
    /// Whether this entry targets the local cache (`local: true`).
    pub local: bool,
    /// Written `.cache.ctmt` path.
    pub cache_path: PathBuf,
}

/// A command execution failure encountered during [`sync`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommandFailure {
    /// Command string (cache key).
    pub key: String,
    /// SHA-256 hex digest of `key`.
    pub hash: String,
    /// Whether this entry targets the local cache (`local: true`).
    pub local: bool,
    /// Exit status if available.
    pub status: Option<i32>,
    /// Human-readable error description.
    pub error: String,
}

/// Output of [`sync`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SyncReport {
    /// Discovered vault root directory.
    pub vault_root: PathBuf,
    /// Whether `--dry-run` was enabled.
    pub dry_run: bool,
    /// Commands whose cache entries were updated (empty on `--dry-run`).
    pub updated: Vec<SyncedCommand>,
    /// Commands that would be executed (populated on `--dry-run`).
    pub planned: Vec<PlannedCommand>,
    /// Untrusted/denied commands detected during `--dry-run`.
    pub untrusted: Vec<UntrustedCommand>,
    /// Count of matching commands skipped because their cache was already `Ok`.
    pub skipped_ok: usize,
    /// Matching commands skipped because they were `Corrupt` without `--force`.
    pub corrupt: Vec<CommandEntryReport>,
}

/// Output of [`clean`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CleanReport {
    /// Discovered vault root directory.
    pub vault_root: PathBuf,
    /// Whether `--dry-run` was enabled.
    pub dry_run: bool,
    /// Orphaned `.cache.ctmt` files removed (or slated for removal on `--dry-run`).
    pub removed: Vec<OrphanEntry>,
}

/// Read-only verification of all `$cache.command(...)` entries and orphaned cache files.
///
/// Never executes shell commands and never requires trust approvals.
pub fn check(path: &Path) -> Result<CheckReport, CoreError> {
    let ctx = collect_vault(path)?;
    let mut entries = Vec::with_capacity(ctx.commands.len());
    let mut counts = CheckCounts::default();

    for target in ctx.commands {
        let status = inspect_entry(&target, &ctx.vault_root, &ctx.canonical_root)?;
        match &status {
            EntryStatus::Ok => counts.ok += 1,
            EntryStatus::Missing => counts.missing += 1,
            EntryStatus::Stale { .. } => counts.stale += 1,
            EntryStatus::Corrupt { .. } => counts.corrupt += 1,
        }
        entries.push(into_entry_report(target, status));
    }

    let orphaned = find_orphans(
        ctx.shared_cache_dir.as_deref(),
        ctx.local_cache_dir.as_deref(),
        &ctx.all_vault_hashes,
    )?;
    counts.orphaned = orphaned.len();

    Ok(CheckReport {
        vault_root: ctx.vault_root,
        entries,
        orphaned,
        counts,
    })
}

/// Lists all referenced `$cache.command(...)` entries with their cache status
/// and trust status, alongside any orphaned `.cache.ctmt` files.
///
/// Never executes shell commands.
pub fn list(path: &Path) -> Result<ListReport, CoreError> {
    let ctx = collect_vault(path)?;
    let trust_db = TrustDb::load()?;
    let mut entries = Vec::with_capacity(ctx.commands.len());

    for target in ctx.commands {
        let status = inspect_entry(&target, &ctx.vault_root, &ctx.canonical_root)?;
        let trust = trust_db.status(&ctx.vault_root, &target.key);
        entries.push(ListEntry {
            key: target.key,
            hash: target.hash,
            local: target.local,
            cache_path: target.cache_path,
            inputs: target.inputs,
            sites: target.sites,
            status,
            trust,
        });
    }

    let orphaned = find_orphans(
        ctx.shared_cache_dir.as_deref(),
        ctx.local_cache_dir.as_deref(),
        &ctx.all_vault_hashes,
    )?;

    Ok(ListReport {
        vault_root: ctx.vault_root,
        entries,
        orphaned,
    })
}

/// Executes approved missing/stale (or all, when `force`) `$cache.command(...)`
/// commands and updates their `.cache.ctmt` files atomically.
///
/// Refuses to execute any command when one or more selected commands are not
/// `Allowed` in the machine-local trust database (unless `allow_all` is set),
/// returning [`CoreError::Untrusted`] with the full untrusted list.
pub fn sync(path: &Path, options: SyncOptions) -> Result<SyncReport, CoreError> {
    let ctx = collect_vault(path)?;
    let trust_db = if options.allow_all {
        None
    } else {
        Some(TrustDb::load()?)
    };

    let mut selected: Vec<(CommandTarget, EntryStatus, TrustState)> = Vec::new();
    let mut skipped_ok = 0usize;
    let mut corrupt = Vec::new();

    for target in ctx.commands {
        if let Some(filter) = options.only.as_deref()
            && !matches_only(&target, filter)
        {
            continue;
        }
        let status = inspect_entry(&target, &ctx.vault_root, &ctx.canonical_root)?;
        let should_run = if options.force {
            true
        } else {
            match &status {
                EntryStatus::Missing | EntryStatus::Stale { .. } => true,
                EntryStatus::Ok => {
                    skipped_ok += 1;
                    false
                }
                EntryStatus::Corrupt { .. } => {
                    corrupt.push(into_entry_report(target.clone(), status.clone()));
                    false
                }
            }
        };

        if should_run {
            let trust = match &trust_db {
                Some(db) => db.status(&ctx.vault_root, &target.key),
                None => TrustState::Allowed,
            };
            selected.push((target, status, trust));
        }
    }

    let untrusted: Vec<UntrustedCommand> = selected
        .iter()
        .filter(|(_, _, trust)| !options.allow_all && *trust != TrustState::Allowed)
        .map(|(target, _, trust)| UntrustedCommand {
            key: target.key.clone(),
            hash: target.hash.clone(),
            local: target.local,
            trust: *trust,
        })
        .collect();

    if options.dry_run {
        let planned = selected
            .into_iter()
            .map(|(target, status, trust)| PlannedCommand {
                key: target.key,
                hash: target.hash,
                local: target.local,
                cache_path: target.cache_path,
                status,
                trust,
            })
            .collect();
        return Ok(SyncReport {
            vault_root: ctx.vault_root,
            dry_run: true,
            updated: Vec::new(),
            planned,
            untrusted,
            skipped_ok,
            corrupt,
        });
    }

    if !untrusted.is_empty() {
        return Err(CoreError::Untrusted(untrusted));
    }

    // Validate and hash all declared inputs before executing commands so missing
    // inputs fail cleanly without leaving partial runs.
    let mut prepared: Vec<(CommandTarget, BTreeMap<String, String>)> =
        Vec::with_capacity(selected.len());
    for (target, _, _) in selected {
        let mut input_hashes = BTreeMap::new();
        for input in &target.inputs {
            let digest = hash_input_file(&ctx.vault_root, &ctx.canonical_root, input)?;
            input_hashes.insert(input.clone(), digest);
        }
        prepared.push((target, input_hashes));
    }

    let vault_root = &ctx.vault_root;
    let exec_results =
        tetch_exec::run_parallel(options.jobs, prepared, |(target, input_hashes)| {
            let outcome = tetch_exec::run_command(vault_root, &target.key);
            (target, input_hashes, outcome)
        })
        .map_err(CoreError::Parallel)?;

    let mut updated = Vec::new();
    let mut failures = Vec::new();

    for (target, input_hashes, outcome) in exec_results {
        match outcome {
            Ok(output) => {
                write_cache_entry(&target.cache_path, &target.key, output.stdout, input_hashes)?;
                updated.push(SyncedCommand {
                    key: target.key,
                    hash: target.hash,
                    local: target.local,
                    cache_path: target.cache_path,
                });
            }
            Err(err) => {
                let status = match &err {
                    tetch_exec::ExecError::NonZero { status, .. } => *status,
                    _ => None,
                };
                failures.push(CommandFailure {
                    key: target.key,
                    hash: target.hash,
                    local: target.local,
                    status,
                    error: err.to_string(),
                });
            }
        }
    }

    if !failures.is_empty() {
        return Err(CoreError::CommandFailed(failures));
    }

    Ok(SyncReport {
        vault_root: ctx.vault_root,
        dry_run: false,
        updated,
        planned: Vec::new(),
        untrusted: Vec::new(),
        skipped_ok,
        corrupt,
    })
}

/// Removes orphaned `.cache.ctmt` files from enabled cache directories
/// (or lists them without deleting when `dry_run` is `true`).
pub fn clean(path: &Path, dry_run: bool) -> Result<CleanReport, CoreError> {
    let ctx = collect_vault(path)?;
    let orphaned = find_orphans(
        ctx.shared_cache_dir.as_deref(),
        ctx.local_cache_dir.as_deref(),
        &ctx.all_vault_hashes,
    )?;

    if !dry_run {
        for entry in &orphaned {
            fs::remove_file(&entry.path).map_err(|source| CoreError::Io {
                path: entry.path.clone(),
                source,
            })?;
        }
    }

    Ok(CleanReport {
        vault_root: ctx.vault_root,
        dry_run,
        removed: orphaned,
    })
}

fn matches_only(target: &CommandTarget, filter: &str) -> bool {
    target.key == filter || target.hash.starts_with(filter)
}

fn into_entry_report(target: CommandTarget, status: EntryStatus) -> CommandEntryReport {
    CommandEntryReport {
        key: target.key,
        hash: target.hash,
        local: target.local,
        cache_path: target.cache_path,
        inputs: target.inputs,
        sites: target.sites,
        status,
    }
}
