//! =[ tetch-core ]
//!
//! Layer 1 core logic for `tetch`, the external command cache producer for
//! Tomet (`$cache.command(...)`).
//!
//! `tetch-core` performs no direct process spawning (subprocess execution
//! is confined exclusively to `tetch-exec` at Layer 0).
//!
//! =[ Responsibilities ]
//!
//! - (Collection) [`collect`] discovers the governing vault (`vault.config.tmt`),
//!   indexes `.tmt` and `.ctmt` files, and deduplicates `$cache.command(...)`
//!   requests by `(local, key)` while merging declared `inputs`.
//! - (State & Hashing) [`state`] hashes declared `inputs` (rejecting path
//!   traversal outside the vault), inspects `.cache.ctmt` entries, and finds
//!   orphaned cache files.
//! - (Trust Boundary) [`trust`] manages the machine-local trust database at
//!   `$XDG_DATA_HOME/tetch/trust.json` (overridable via `TETCH_DATA_DIR`).
//! - (Operations) [`ops`] implements [`check`], [`list`], [`sync`], and [`clean`].

pub mod collect;
pub mod error;
pub mod ops;
pub mod state;
pub mod trust;

pub use collect::{CommandSite, CommandTarget, VaultContext, collect_vault};
pub use error::CoreError;
pub use ops::{
    CheckCounts, CheckReport, CleanReport, CommandEntryReport, CommandFailure, ListEntry,
    ListReport, PlannedCommand, SyncOptions, SyncReport, SyncedCommand, UntrustedCommand, check,
    clean, list, sync,
};
pub use state::{EntryStatus, OrphanEntry};
pub use trust::{
    TRUST_SCHEMA_VERSION, TrustDb, TrustState, canonical_vault_key, default_trust_path,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct Sandbox {
        root: PathBuf,
        data_dir: PathBuf,
        local_cache_dir: PathBuf,
    }

    impl Sandbox {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "tetch_core_{tag}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let base = std::env::temp_dir().join(unique);
            let root = base.join("vault");
            let data_dir = base.join("data");
            let local_cache_dir = base.join("local-cache");
            fs::create_dir_all(&root).unwrap();
            fs::create_dir_all(&data_dir).unwrap();
            fs::create_dir_all(&local_cache_dir).unwrap();
            Self {
                root,
                data_dir,
                local_cache_dir,
            }
        }

        fn write(&self, rel: &str, content: &str) -> PathBuf {
            let path = self.root.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, content).unwrap();
            path
        }

        fn with_env<T>(&self, f: impl FnOnce() -> T) -> T {
            let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let prev_data = std::env::var_os("TETCH_DATA_DIR");
            let prev_cache = std::env::var_os("TOMET_CACHE_DIR");
            unsafe {
                std::env::set_var("TETCH_DATA_DIR", &self.data_dir);
                std::env::set_var("TOMET_CACHE_DIR", &self.local_cache_dir);
            }
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
            unsafe {
                match prev_data {
                    Some(v) => std::env::set_var("TETCH_DATA_DIR", v),
                    None => std::env::remove_var("TETCH_DATA_DIR"),
                }
                match prev_cache {
                    Some(v) => std::env::set_var("TOMET_CACHE_DIR", v),
                    None => std::env::remove_var("TOMET_CACHE_DIR"),
                }
            }
            match result {
                Ok(val) => val,
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            if let Some(base) = self.root.parent() {
                let _ = fs::remove_dir_all(base);
            }
        }
    }

    #[test]
    fn empty_vault_without_cache_declaration_checks_cleanly() {
        let sb = Sandbox::new("empty");
        sb.write("vault.config.tmt", "::kind(config)\n");
        sb.write("note.tmt", "=[ Hello ]\n\nPlain text.\n");

        let report = sb.with_env(|| check(&sb.root).unwrap());
        assert!(report.is_clean());
        assert!(report.entries.is_empty());
        assert!(report.orphaned.is_empty());
    }

    #[test]
    fn command_without_cache_declaration_errors_clearly() {
        let sb = Sandbox::new("no_cache_decl");
        sb.write("vault.config.tmt", "::kind(config)\n");
        sb.write("note.tmt", "Out: $cache.command(\"echo hi\")\n");

        let err = sb.with_env(|| check(&sb.root).unwrap_err());
        assert!(matches!(err, CoreError::Config(_)), "got {err:?}");
    }

    #[test]
    fn local_command_without_local_enabled_errors_clearly() {
        let sb = Sandbox::new("no_local_decl");
        sb.write("vault.config.tmt", "::cache(dir: \".tomet/cache\")\n");
        sb.write(
            "note.tmt",
            "Out: $cache.command(\"echo hi\", local: true)\n",
        );

        let err = sb.with_env(|| check(&sb.root).unwrap_err());
        assert!(matches!(err, CoreError::Config(_)), "got {err:?}");
    }

    #[test]
    fn trust_db_lifecycle_allow_deny_untrust_and_persistence() {
        let sb = Sandbox::new("trust_lifecycle");
        sb.write("vault.config.tmt", "::cache(dir: \".tomet/cache\")\n");

        sb.with_env(|| {
            let trust_path = default_trust_path().unwrap();
            assert_eq!(trust_path, sb.data_dir.join("trust.json"));

            let mut db = TrustDb::load().unwrap();
            assert_eq!(db.status(&sb.root, "echo hi"), TrustState::Untrusted);

            db.allow(&sb.root, "echo hi");
            db.deny(&sb.root, "rm -rf /");
            db.save().unwrap();

            let reloaded = TrustDb::load().unwrap();
            assert_eq!(reloaded.status(&sb.root, "echo hi"), TrustState::Allowed);
            assert_eq!(reloaded.status(&sb.root, "rm -rf /"), TrustState::Denied);
            assert_eq!(reloaded.status(&sb.root, "echo hi "), TrustState::Untrusted);

            let mut db2 = reloaded;
            db2.untrust(&sb.root, "echo hi");
            db2.untrust(&sb.root, "rm -rf /");
            db2.save().unwrap();

            let final_db = TrustDb::load().unwrap();
            assert!(final_db.vaults.is_empty());
            assert_eq!(final_db.status(&sb.root, "echo hi"), TrustState::Untrusted);
        });
    }

    #[test]
    fn sync_refuses_untrusted_and_denied_commands_without_running_them() {
        let sb = Sandbox::new("untrusted_refusal");
        sb.write("vault.config.tmt", "::cache(dir: \".tomet/cache\")\n");
        sb.write("note.tmt", "Out: $cache.command(\"touch ran.marker\")\n");

        sb.with_env(|| {
            let err = sync(&sb.root, SyncOptions::default()).unwrap_err();
            match err {
                CoreError::Untrusted(list) => {
                    assert_eq!(list.len(), 1);
                    assert_eq!(list[0].key, "touch ran.marker");
                    assert_eq!(list[0].trust, TrustState::Untrusted);
                }
                other => panic!("expected Untrusted, got {other:?}"),
            }
            assert!(
                !sb.root.join("ran.marker").exists(),
                "untrusted command must never execute"
            );

            // Denied commands are also refused
            let mut db = TrustDb::load().unwrap();
            db.deny(&sb.root, "touch ran.marker");
            db.save().unwrap();

            let err = sync(&sb.root, SyncOptions::default()).unwrap_err();
            match err {
                CoreError::Untrusted(list) => {
                    assert_eq!(list.len(), 1);
                    assert_eq!(list[0].trust, TrustState::Denied);
                }
                other => panic!("expected Untrusted(Denied), got {other:?}"),
            }
            assert!(!sb.root.join("ran.marker").exists());
        });
    }

    #[test]
    fn check_sync_list_clean_and_inputs_stale_detection_end_to_end() {
        let sb = Sandbox::new("e2e");
        sb.write(
            "vault.config.tmt",
            "::kind(config)\n::cache(dir: \".tomet/cache\", local: true)\n",
        );
        sb.write("scripts/data.txt", "one\ntwo\n");
        sb.write(
            "doc.tmt",
            r#"=[ Doc ]

Lines: $cache.command("grep -c . < scripts/data.txt", inputs: ("scripts/data.txt"))
Local: $cache.command("printf 'local-val\n'", local: true)
"#,
        );
        sb.write(
            "data.ctmt",
            r#"::kind(data)

greeting: $cache.command("printf 'hello-ctmt\n'")
"#,
        );

        sb.with_env(|| {
            // 1. Check before sync -> 3 missing
            let r1 = check(&sb.root).unwrap();
            assert!(!r1.is_clean());
            assert_eq!(r1.counts.missing, 3);
            assert_eq!(r1.counts.ok, 0);

            // 2. List shows Untrusted + Missing
            let lst1 = list(&sb.root).unwrap();
            assert_eq!(lst1.entries.len(), 3);
            assert!(
                lst1.entries
                    .iter()
                    .all(|e| e.trust == TrustState::Untrusted)
            );

            // 3. Dry run shows planned + untrusted without executing
            let dry = sync(
                &sb.root,
                SyncOptions {
                    dry_run: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert!(dry.dry_run);
            assert_eq!(dry.planned.len(), 3);
            assert_eq!(dry.untrusted.len(), 3);

            // 4. Sync with allow_all populates both shared and local caches
            let synced = sync(
                &sb.root,
                SyncOptions {
                    allow_all: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(synced.updated.len(), 3);

            // Verify local cache landed under TOMET_CACHE_DIR
            let local_hash = tomet_cache::key_hash("printf 'local-val\n'");
            let local_entry_path = sb
                .local_cache_dir
                .join("command")
                .join(format!("{local_hash}.cache.ctmt"));
            assert!(local_entry_path.exists());
            let parsed_local = tomet_cache::parse_cache_entry(
                &fs::read_to_string(&local_entry_path).unwrap(),
                Some("printf 'local-val\n'"),
            )
            .unwrap();
            assert_eq!(
                parsed_local.value,
                tomet_ast::Value::Scalar(tomet_scalar::Scalar::Text("local-val".into()))
            );

            // Verify check is now clean!
            let r2 = check(&sb.root).unwrap();
            assert!(r2.is_clean(), "expected clean report, got {r2:?}");
            assert_eq!(r2.counts.ok, 3);

            // 5. Modify input file -> becomes Stale
            sb.write("scripts/data.txt", "one\ntwo\nthree\n");
            let r3 = check(&sb.root).unwrap();
            assert_eq!(r3.counts.ok, 2);
            assert_eq!(r3.counts.stale, 1);

            // 6. Sync again (only the stale command needs re-running!)
            let synced2 = sync(
                &sb.root,
                SyncOptions {
                    allow_all: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(synced2.updated.len(), 1);
            assert_eq!(synced2.skipped_ok, 2);
            assert_eq!(synced2.updated[0].key, "grep -c . < scripts/data.txt");

            let r4 = check(&sb.root).unwrap();
            assert!(r4.is_clean());

            // 7. Remove reference from data.ctmt -> cache file becomes Orphaned
            sb.write("data.ctmt", "::kind(data)\n\ngreeting: \"static\"\n");
            let r5 = check(&sb.root).unwrap();
            assert!(!r5.is_clean());
            assert_eq!(r5.counts.orphaned, 1);
            assert_eq!(r5.orphaned[0].key.as_deref(), Some("printf 'hello-ctmt\n'"));

            // 8. Clean dry-run leaves orphan intact, real clean removes it
            let c_dry = clean(&sb.root, true).unwrap();
            assert_eq!(c_dry.removed.len(), 1);
            assert!(c_dry.removed[0].path.exists());

            let c_real = clean(&sb.root, false).unwrap();
            assert_eq!(c_real.removed.len(), 1);
            assert!(!c_real.removed[0].path.exists());

            let r6 = check(&sb.root).unwrap();
            assert!(r6.is_clean());
        });
    }

    #[test]
    fn sync_only_filter_force_and_failure_preservation() {
        let sb = Sandbox::new("only_force_fail");
        sb.write("vault.config.tmt", "::cache(dir: \".tomet/cache\")\n");
        sb.write("counter.txt", "0");
        sb.write(
            "doc.tmt",
            r#"
A: $cache.command("printf 'alpha\n'")
B: $cache.command("printf 'beta\n'")
"#,
        );

        sb.with_env(|| {
            let hash_a = tomet_cache::key_hash("printf 'alpha\n'");
            let prefix_a = &hash_a[..8];

            // Sync only A by hash prefix
            let s1 = sync(
                &sb.root,
                SyncOptions {
                    only: Some(prefix_a.to_string()),
                    allow_all: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(s1.updated.len(), 1);
            assert_eq!(s1.updated[0].key, "printf 'alpha\n'");

            let c1 = check(&sb.root).unwrap();
            assert_eq!(c1.counts.ok, 1);
            assert_eq!(c1.counts.missing, 1);

            // Sync only B by exact key
            let s2 = sync(
                &sb.root,
                SyncOptions {
                    only: Some("printf 'beta\n'".to_string()),
                    allow_all: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(s2.updated.len(), 1);
            assert_eq!(s2.updated[0].key, "printf 'beta\n'");

            // Corrupt A on disk -> check reports Corrupt; sync without force skips it; force repairs it
            let path_a = s1.updated[0].cache_path.clone();
            fs::write(&path_a, "::kind(note)\nkey: \"wrong\"\n").unwrap();

            let c2 = check(&sb.root).unwrap();
            assert_eq!(c2.counts.corrupt, 1);

            let s3 = sync(
                &sb.root,
                SyncOptions {
                    allow_all: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(s3.updated.len(), 0);
            assert_eq!(s3.corrupt.len(), 1);

            let s4 = sync(
                &sb.root,
                SyncOptions {
                    force: true,
                    allow_all: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(s4.updated.len(), 2);
            assert!(check(&sb.root).unwrap().is_clean());

            // Non-zero exit must fail and leave existing valid cache untouched
            sb.write("doc.tmt", "F: $cache.command(\"cat maybe_ok && exit 7\")\n");
            let fail_hash = tomet_cache::key_hash("cat maybe_ok && exit 7");
            let fail_cache_path = sb
                .root
                .join(".tomet/cache/command")
                .join(format!("{fail_hash}.cache.ctmt"));
            let valid_cache = tomet_cache::format_cache_entry(&tomet_cache::CacheEntry {
                key: "cat maybe_ok && exit 7".into(),
                value: tomet_ast::Value::Scalar(tomet_scalar::Scalar::Text("preserved".into())),
                meta: None,
            });
            fs::create_dir_all(fail_cache_path.parent().unwrap()).unwrap();
            fs::write(&fail_cache_path, &valid_cache).unwrap();

            let err = sync(
                &sb.root,
                SyncOptions {
                    force: true,
                    allow_all: true,
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert!(matches!(err, CoreError::CommandFailed(_)), "got {err:?}");
            assert_eq!(fs::read_to_string(&fail_cache_path).unwrap(), valid_cache);
        });
    }

    #[test]
    fn deduplicates_identical_commands_and_merges_inputs() {
        let sb = Sandbox::new("dedup");
        sb.write("vault.config.tmt", "::cache(dir: \".tomet/cache\")\n");
        sb.write("a.txt", "aaa\n");
        sb.write("b.txt", "bbb\n");
        sb.write(
            "one.tmt",
            "X: $cache.command(\"printf 'ok\\n'\", inputs: (\"b.txt\"))\n",
        );
        sb.write(
            "two.tmt",
            "Y: $cache.command(\"printf 'ok\\n'\", inputs: (\"./a.txt\", \"b.txt\"))\n",
        );

        sb.with_env(|| {
            let ctx = collect_vault(&sb.root).unwrap();
            assert_eq!(ctx.commands.len(), 1);
            assert_eq!(ctx.commands[0].inputs, vec!["a.txt", "b.txt"]);
            assert_eq!(ctx.commands[0].sites.len(), 2);

            let synced = sync(
                &sb.root,
                SyncOptions {
                    allow_all: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(synced.updated.len(), 1);
            assert!(check(&sb.root).unwrap().is_clean());

            // Changing a.txt invalidates even though one.tmt only named b.txt
            sb.write("a.txt", "changed\n");
            let report = check(&sb.root).unwrap();
            assert_eq!(report.counts.stale, 1);
        });
    }

    #[test]
    fn rejects_input_path_traversal_outside_vault() {
        let sb = Sandbox::new("traversal");
        sb.write("vault.config.tmt", "::cache(dir: \".tomet/cache\")\n");
        sb.write(
            "doc.tmt",
            "Bad: $cache.command(\"echo x\", inputs: (\"../secret.txt\"))\n",
        );

        let err = sb.with_env(|| check(&sb.root).unwrap_err());
        assert!(
            matches!(err, CoreError::InvalidInputPath { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn detects_stale_when_input_file_missing_or_inputs_list_changes() {
        let sb = Sandbox::new("inputs_changed");
        sb.write("vault.config.tmt", "::cache(dir: \".tomet/cache\")\n");
        sb.write("dep.txt", "v1\n");
        sb.write(
            "doc.tmt",
            "Cmd: $cache.command(\"printf 'ok\\n'\", inputs: (\"dep.txt\"))\n",
        );

        sb.with_env(|| {
            sync(
                &sb.root,
                SyncOptions {
                    allow_all: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert!(check(&sb.root).unwrap().is_clean());

            // Delete dep.txt -> Stale
            fs::remove_file(sb.root.join("dep.txt")).unwrap();
            let r_missing_input = check(&sb.root).unwrap();
            assert_eq!(r_missing_input.counts.stale, 1);

            // Restore dep.txt -> Ok again
            sb.write("dep.txt", "v1\n");
            assert!(check(&sb.root).unwrap().is_clean());

            // Remove inputs from document while cache still records meta.inputs -> Stale
            sb.write("doc.tmt", "Cmd: $cache.command(\"printf 'ok\\n'\")\n");
            let r_list_changed = check(&sb.root).unwrap();
            assert_eq!(r_list_changed.counts.stale, 1);
        });
    }

    #[test]
    fn tomet_load_resolves_synced_cache_entries_end_to_end() {
        let sb = Sandbox::new("tomet_interop");
        sb.write(
            "vault.config.tmt",
            "::kind(config)\n::cache(dir: \".tomet/cache\", local: true)\n",
        );
        sb.write("items.txt", "a\nb\n");
        let doc_path = sb.write(
            "doc.tmt",
            r#"::kind(guide)

=[ Interop ]

Count: $cache.command("grep -c . < items.txt", inputs: ("items.txt"))
Local: $cache.command("printf 'from-local\n'", local: true)
"#,
        );

        sb.with_env(|| {
            sync(
                &sb.root,
                SyncOptions {
                    allow_all: true,
                    ..Default::default()
                },
            )
            .unwrap();

            let vault = tomet_load::Vault::discover(&sb.root);
            let (mut doc, _) = vault.file(&doc_path).unwrap();
            let prepared = vault.prepare(&mut doc, &doc_path);
            assert!(
                prepared.unresolved.is_empty(),
                "expected all $cache.command calls to resolve, got {:?}",
                prepared.unresolved
            );
            let serialized = format!("{doc:?}");
            assert!(serialized.contains("\"2\""), "doc was: {serialized}");
            assert!(
                serialized.contains("\"from-local\""),
                "doc was: {serialized}"
            );
        });
    }
}
