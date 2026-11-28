//! Output formatting (human-readable text and JSON) for `tetch`.

use std::path::Path;

use tetch_core::{
    CheckReport, CleanReport, CommandFailure, EntryStatus, ListReport, SyncReport, TrustState,
    UntrustedCommand,
};

fn emit_pretty<F>(serialize: F) -> Result<(), serde_json::Error>
where
    F: FnOnce() -> Result<String, serde_json::Error>,
{
    let text = serialize()?;
    println!("{text}");
    Ok(())
}

/// Prints a [`CheckReport`] as text or pretty-formatted JSON.
pub fn print_check(report: &CheckReport, json: bool) -> Result<(), serde_json::Error> {
    if json {
        return emit_pretty(|| serde_json::to_string_pretty(report));
    }
    print_check_text(report);
    Ok(())
}

/// Prints a [`CheckReport`] in human-readable form.
fn print_check_text(report: &CheckReport) {
    if report.is_clean() {
        let count = report.entries.len();
        let noun = if count == 1 { "entry" } else { "entries" };
        println!("tetch: ok ({count} {noun})");
        return;
    }

    for entry in &report.entries {
        match &entry.status {
            EntryStatus::Ok => {}
            EntryStatus::Missing => {
                println!(
                    "  {:<8}  {:<6}  {}  {}",
                    "missing",
                    scope_label(entry.local),
                    short_hash(&entry.hash),
                    entry.key
                );
            }
            EntryStatus::Stale { reason } => {
                println!(
                    "  {:<8}  {:<6}  {}  {} ({reason})",
                    "stale",
                    scope_label(entry.local),
                    short_hash(&entry.hash),
                    entry.key
                );
            }
            EntryStatus::Corrupt { reason } => {
                println!(
                    "  {:<8}  {:<6}  {}  {} ({reason})",
                    "corrupt",
                    scope_label(entry.local),
                    short_hash(&entry.hash),
                    entry.key
                );
            }
        }
    }

    for orphan in &report.orphaned {
        let key_note = orphan
            .key
            .as_deref()
            .map(|k| format!(" (key: {k})"))
            .unwrap_or_default();
        println!(
            "  {:<8}  {:<6}  {}  {}{key_note}",
            "orphaned",
            scope_label(orphan.local),
            short_hash(&orphan.hash),
            orphan.path.display()
        );
    }

    let c = &report.counts;
    println!(
        "tetch: check failed (ok: {}, missing: {}, stale: {}, corrupt: {}, orphaned: {})",
        c.ok, c.missing, c.stale, c.corrupt, c.orphaned
    );
}

/// Prints a [`ListReport`] as text or pretty-formatted JSON.
pub fn print_list(report: &ListReport, json: bool) -> Result<(), serde_json::Error> {
    if json {
        return emit_pretty(|| serde_json::to_string_pretty(report));
    }
    print_list_text(report);
    Ok(())
}

/// Prints a [`ListReport`] in human-readable form.
fn print_list_text(report: &ListReport) {
    if report.entries.is_empty() && report.orphaned.is_empty() {
        println!("tetch: no $cache.command entries found");
        return;
    }

    for entry in &report.entries {
        let (status_label, detail) = status_label_and_detail(&entry.status);
        let detail_suffix = detail.map(|d| format!(" ({d})")).unwrap_or_default();
        println!(
            "{:<8}  {:<6}  {:<9}  {}  {}{detail_suffix}",
            status_label,
            scope_label(entry.local),
            entry.trust.as_str(),
            short_hash(&entry.hash),
            entry.key
        );
    }

    for orphan in &report.orphaned {
        let key_note = orphan
            .key
            .as_deref()
            .map(|k| format!(" (key: {k})"))
            .unwrap_or_default();
        println!(
            "{:<8}  {:<6}  {:<9}  {}  {}{key_note}",
            "orphaned",
            scope_label(orphan.local),
            "-",
            short_hash(&orphan.hash),
            orphan.path.display()
        );
    }
}

/// Prints a [`SyncReport`] as text or pretty-formatted JSON.
pub fn print_sync(report: &SyncReport, json: bool) -> Result<(), serde_json::Error> {
    if json {
        return emit_pretty(|| serde_json::to_string_pretty(report));
    }
    print_sync_text(report);
    Ok(())
}

/// Prints a [`SyncReport`] in human-readable form.
fn print_sync_text(report: &SyncReport) {
    if report.dry_run {
        for planned in &report.planned {
            let (status_label, _) = status_label_and_detail(&planned.status);
            println!(
                "would run [{}] {}  {} (status: {}, trust: {})",
                scope_label(planned.local),
                short_hash(&planned.hash),
                planned.key,
                status_label,
                planned.trust
            );
        }
        if !report.untrusted.is_empty() {
            println!(
                "tetch: dry-run found {} untrusted/denied command(s); run `tetch allow` before syncing",
                report.untrusted.len()
            );
        }
        println!(
            "tetch: dry-run ({} planned, {} up-to-date, {} corrupt skipped)",
            report.planned.len(),
            report.skipped_ok,
            report.corrupt.len()
        );
        return;
    }

    for synced in &report.updated {
        println!(
            "updated [{}] {}  {}",
            scope_label(synced.local),
            short_hash(&synced.hash),
            synced.key
        );
    }
    for corrupt in &report.corrupt {
        let reason = match &corrupt.status {
            EntryStatus::Corrupt { reason } => reason.as_str(),
            _ => "corrupt",
        };
        eprintln!(
            "tetch: skipped corrupt [{}] {}  {} ({reason}; use --force to overwrite)",
            scope_label(corrupt.local),
            short_hash(&corrupt.hash),
            corrupt.key
        );
    }

    println!(
        "tetch: synced {} command(s), {} up-to-date",
        report.updated.len(),
        report.skipped_ok
    );
}

/// Prints a [`CleanReport`] as text or pretty-formatted JSON.
pub fn print_clean(report: &CleanReport, json: bool) -> Result<(), serde_json::Error> {
    if json {
        return emit_pretty(|| serde_json::to_string_pretty(report));
    }
    print_clean_text(report);
    Ok(())
}

/// Prints a [`CleanReport`] in human-readable form.
fn print_clean_text(report: &CleanReport) {
    if report.removed.is_empty() {
        println!("tetch: no orphaned cache files");
        return;
    }

    let verb = if report.dry_run {
        "would remove"
    } else {
        "removed"
    };
    for orphan in &report.removed {
        let key_note = orphan
            .key
            .as_deref()
            .map(|k| format!(" (key: {k})"))
            .unwrap_or_default();
        println!(
            "{verb} [{}] {}  {}{key_note}",
            scope_label(orphan.local),
            short_hash(&orphan.hash),
            orphan.path.display()
        );
    }
}

/// Prints an untrusted/denied command rejection report.
pub fn print_untrusted(
    list: &[UntrustedCommand],
    path: &Path,
    json: bool,
) -> Result<(), serde_json::Error> {
    if json {
        let payload = serde_json::json!({
            "error": "untrusted",
            "message": format!("{} command(s) are not trusted", list.len()),
            "untrusted": list,
            "hint": format!(
                "run `tetch allow {}` to trust these commands, or pass `--allow-all` in controlled CI environments",
                path.display()
            ),
        });
        return emit_pretty(|| serde_json::to_string_pretty(&payload));
    }

    eprintln!(
        "tetch: refusing to execute {} untrusted or denied command(s):",
        list.len()
    );
    for item in list {
        eprintln!(
            "  [{}] [{}] {}  {}",
            item.trust,
            scope_label(item.local),
            short_hash(&item.hash),
            item.key
        );
    }
    eprintln!(
        "hint: run `tetch allow {}` (or add `--only <key|hash>`) to approve, or pass `--allow-all`",
        path.display()
    );
    Ok(())
}

/// Prints command execution failures from `tetch sync`.
pub fn print_command_failures(
    failures: &[CommandFailure],
    json: bool,
) -> Result<(), serde_json::Error> {
    if json {
        let payload = serde_json::json!({
            "error": "command_failed",
            "message": format!("{} command(s) failed", failures.len()),
            "failures": failures,
        });
        return emit_pretty(|| serde_json::to_string_pretty(&payload));
    }

    for failure in failures {
        eprintln!(
            "tetch: command failed [{}] {}: {}",
            short_hash(&failure.hash),
            failure.key,
            failure.error
        );
    }
    Ok(())
}

/// Prints a trust database update summary (`allow`, `deny`, or `untrust`).
pub fn print_trust_update(
    vault_root: &Path,
    state: TrustState,
    updated: &[String],
    json: bool,
) -> Result<(), serde_json::Error> {
    if json {
        let payload = serde_json::json!({
            "vault_root": vault_root,
            "state": state,
            "updated": updated,
        });
        return emit_pretty(|| serde_json::to_string_pretty(&payload));
    }

    if updated.is_empty() {
        println!("tetch: no $cache.command entries to mark as {state}");
        return Ok(());
    }

    for key in updated {
        println!("{state}: {key}");
    }
    println!(
        "tetch: marked {} command(s) as {state}",
        updated.len()
    );
    Ok(())
}

fn scope_label(local: bool) -> &'static str {
    if local { "local" } else { "shared" }
}

fn short_hash(hash: &str) -> &str {
    let end = hash.len().min(8);
    &hash[..end]
}

fn status_label_and_detail(status: &EntryStatus) -> (&'static str, Option<&str>) {
    match status {
        EntryStatus::Ok => ("ok", None),
        EntryStatus::Missing => ("missing", None),
        EntryStatus::Stale { reason } => ("stale", Some(reason.as_str())),
        EntryStatus::Corrupt { reason } => ("corrupt", Some(reason.as_str())),
    }
}
