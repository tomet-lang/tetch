//! End-to-end CLI integration tests for the `tetch` binary.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

static SANDBOX_SEQ: AtomicU64 = AtomicU64::new(0);

struct CliSandbox {
    base: PathBuf,
    vault: PathBuf,
    data_dir: PathBuf,
    local_cache_dir: PathBuf,
}

impl CliSandbox {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = SANDBOX_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "tetch_cli_{tag}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        let vault = base.join("vault");
        let data_dir = base.join("data");
        let local_cache_dir = base.join("local-cache");
        fs::create_dir_all(&vault).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&local_cache_dir).unwrap();
        Self {
            base,
            vault,
            data_dir,
            local_cache_dir,
        }
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let path = self.vault.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, content).unwrap();
        path
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_in(&self.vault, args)
    }

    fn run_in(&self, cwd: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_tetch"))
            .args(args)
            .current_dir(cwd)
            .env("TETCH_DATA_DIR", &self.data_dir)
            .env("TOMET_CACHE_DIR", &self.local_cache_dir)
            .output()
            .expect("failed to execute tetch binary")
    }
}

impl Drop for CliSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn version_prints_package_version_and_exits_zero() {
    let sb = CliSandbox::new("version");
    let out = sb.run(&["--version"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_str(&out));
    assert_eq!(
        stdout_str(&out).trim(),
        concat!("tetch ", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn check_on_vault_without_cache_or_commands_exits_zero() {
    let sb = CliSandbox::new("empty_vault");
    sb.write("vault.config.tmt", "::kind(config)\n");
    sb.write("note.tmt", "=[ Note ]\n\nNothing cached here.\n");

    let out = sb.run(&["check"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_str(&out));

    let json_out = sb.run(&["check", ".", "--json"]);
    assert_eq!(json_out.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed["entries"].as_array().unwrap().len(), 0);
    assert_eq!(parsed["orphaned"].as_array().unwrap().len(), 0);
}

#[test]
fn check_sync_allow_stale_clean_deny_allow_all_and_local_end_to_end() {
    let sb = CliSandbox::new("e2e");
    sb.write(
        "vault.config.tmt",
        "::kind(config)\n::cache(dir: \".tomet/cache\", local: true)\n",
    );
    sb.write("inputs/data.txt", "one\ntwo\n");
    sb.write(
        "doc.tmt",
        r#"=[ Doc ]

Count: $cache.command("grep -c . < inputs/data.txt", inputs: ("inputs/data.txt"))
Local: $cache.command("printf 'local-hello\n'", local: true)
"#,
    );

    // 1. Check before sync -> exit 1 (missing), --json emits valid JSON.
    let check1 = sb.run(&["check"]);
    assert_eq!(
        check1.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        stdout_str(&check1),
        stderr_str(&check1)
    );
    assert!(stdout_str(&check1).contains("missing"));

    let check1_json = sb.run(&["check", "--json"]);
    assert_eq!(check1_json.status.code(), Some(1));
    let check1_val: Value = serde_json::from_slice(&check1_json.stdout).unwrap();
    assert_eq!(check1_val["counts"]["missing"], 2);
    assert_eq!(check1_val["entries"].as_array().unwrap().len(), 2);

    // 2. Sync without approval -> exit 126, writes NO cache files.
    let sync_untrusted = sb.run(&["sync"]);
    assert_eq!(
        sync_untrusted.status.code(),
        Some(126),
        "stderr: {}",
        stderr_str(&sync_untrusted)
    );
    assert!(stderr_str(&sync_untrusted).contains("tetch allow"));
    assert!(!sb.vault.join(".tomet/cache").exists());
    assert!(!sb.local_cache_dir.join("command").exists());

    let sync_untrusted_json = sb.run(&["sync", "--json"]);
    assert_eq!(sync_untrusted_json.status.code(), Some(126));
    let untrusted_val: Value = serde_json::from_slice(&sync_untrusted_json.stdout).unwrap();
    assert_eq!(untrusted_val["error"], "untrusted");
    assert_eq!(untrusted_val["untrusted"].as_array().unwrap().len(), 2);

    // 3. Dry-run does not execute or write cache files.
    let sync_dry = sb.run(&["sync", "--dry-run"]);
    assert_eq!(sync_dry.status.code(), Some(0));
    assert!(!sb.vault.join(".tomet/cache").exists());

    // 4. `tetch allow` exits 0, then `tetch sync` exits 0 and writes .cache.ctmt.
    let allow_out = sb.run(&["allow"]);
    assert_eq!(
        allow_out.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&allow_out)
    );

    let sync_ok = sb.run(&["sync", "-j", "2"]);
    assert_eq!(
        sync_ok.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&sync_ok)
    );

    // 5. `tetch check` exits 0; `tetch list --json` shows `ok`, `allowed`, shared & local.
    let check2 = sb.run(&["check"]);
    assert_eq!(check2.status.code(), Some(0));

    let list_json = sb.run(&["list", "--json"]);
    assert_eq!(list_json.status.code(), Some(0));
    let list_val: Value = serde_json::from_slice(&list_json.stdout).unwrap();
    let entries = list_val["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    for entry in entries {
        assert_eq!(entry["status"]["status"], "ok");
        assert_eq!(entry["trust"], "allowed");
        let raw_cache_path = PathBuf::from(entry["cache_path"].as_str().unwrap());
        let cache_path = if raw_cache_path.is_absolute() {
            raw_cache_path
        } else {
            sb.vault.join(&raw_cache_path)
        };
        assert!(cache_path.exists(), "missing cache file at {cache_path:?}");
        if entry["local"].as_bool().unwrap() {
            assert!(
                cache_path.starts_with(&sb.local_cache_dir),
                "expected local cache under TOMET_CACHE_DIR, got {cache_path:?}"
            );
            let raw = fs::read_to_string(&cache_path).unwrap();
            assert!(raw.contains("local-hello"));
        } else {
            let canon_cache = fs::canonicalize(&cache_path).unwrap();
            let canon_shared = fs::canonicalize(sb.vault.join(".tomet/cache")).unwrap();
            assert!(canon_cache.starts_with(&canon_shared));
            let raw = fs::read_to_string(&cache_path).unwrap();
            assert!(raw.contains("\"2\""));
        }
    }

    // 6. Modify input file -> `check` exits 1 (stale) -> `sync` exits 0 -> `check` exits 0.
    sb.write("inputs/data.txt", "one\ntwo\nthree\n");
    let check_stale = sb.run(&["check", "--json"]);
    assert_eq!(check_stale.status.code(), Some(1));
    let stale_val: Value = serde_json::from_slice(&check_stale.stdout).unwrap();
    assert_eq!(stale_val["counts"]["stale"], 1);
    assert_eq!(stale_val["counts"]["ok"], 1);

    let sync_stale = sb.run(&["sync"]);
    assert_eq!(sync_stale.status.code(), Some(0));
    assert_eq!(sb.run(&["check"]).status.code(), Some(0));

    // 7. Remove `$cache.command` from document -> `check` exits 1 (orphaned) -> `clean` -> `check` exits 0.
    sb.write(
        "doc.tmt",
        "=[ Doc ]\n\nLocal: $cache.command(\"printf 'local-hello\\n'\", local: true)\n",
    );
    let check_orphan = sb.run(&["check", "--json"]);
    assert_eq!(check_orphan.status.code(), Some(1));
    let orphan_val: Value = serde_json::from_slice(&check_orphan.stdout).unwrap();
    assert_eq!(orphan_val["counts"]["orphaned"], 1);

    let clean_dry = sb.run(&["clean", "--dry-run"]);
    assert_eq!(clean_dry.status.code(), Some(0));
    assert_eq!(sb.run(&["check"]).status.code(), Some(1));

    let clean_real = sb.run(&["clean"]);
    assert_eq!(clean_real.status.code(), Some(0));
    assert_eq!(sb.run(&["check"]).status.code(), Some(0));

    // 8. `tetch deny` -> `tetch sync --force` exits 126; `--allow-all` bypasses trust.
    let deny_out = sb.run(&["deny"]);
    assert_eq!(deny_out.status.code(), Some(0));

    let sync_denied = sb.run(&["sync", "--force"]);
    assert_eq!(sync_denied.status.code(), Some(126));

    let sync_allow_all = sb.run(&["sync", "--force", "--allow-all"]);
    assert_eq!(sync_allow_all.status.code(), Some(0));
}

#[test]
fn trust_only_filter_untrust_and_error_exit_codes() {
    let sb = CliSandbox::new("only_and_errors");
    sb.write("vault.config.tmt", "::cache(dir: \".tomet/cache\")\n");
    sb.write(
        "doc.tmt",
        r#"
A: $cache.command("printf 'alpha\n'")
B: $cache.command("printf 'beta\n'")
"#,
    );

    // Get hash prefix for A via `list --json`.
    let list_out = sb.run(&["list", "--json"]);
    assert_eq!(list_out.status.code(), Some(0));
    let list_val: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    let entries = list_val["entries"].as_array().unwrap();
    let hash_a = entries
        .iter()
        .find(|e| e["key"] == "printf 'alpha\n'")
        .unwrap()["hash"]
        .as_str()
        .unwrap()
        .to_string();
    let prefix_a = &hash_a[..8];

    // `--only` matching nothing -> exit 2.
    let bad_only = sb.run(&["allow", "--only", "does-not-exist"]);
    assert_eq!(bad_only.status.code(), Some(2));

    // Allow only A by hash prefix; syncing only A succeeds, syncing all still refuses B.
    assert_eq!(
        sb.run(&["allow", "--only", prefix_a]).status.code(),
        Some(0)
    );
    assert_eq!(sb.run(&["sync", "--only", prefix_a]).status.code(), Some(0));
    assert_eq!(sb.run(&["sync"]).status.code(), Some(126));

    // Untrust A resets it back to untrusted -> `sync --force --only` now refuses with 126.
    assert_eq!(
        sb.run(&["untrust", "--only", prefix_a]).status.code(),
        Some(0)
    );
    assert_eq!(
        sb.run(&["sync", "--force", "--only", prefix_a])
            .status
            .code(),
        Some(126)
    );

    // Nonexistent target path -> exit 2.
    assert_eq!(sb.run(&["check", "nonexistent-dir"]).status.code(), Some(2));
}

#[test]
fn sync_command_failure_exits_one_and_preserves_cache() {
    let sb = CliSandbox::new("cmd_fail");
    sb.write("vault.config.tmt", "::cache(dir: \".tomet/cache\")\n");
    sb.write(
        "doc.tmt",
        "Fail: $cache.command(\"echo oops >&2; exit 7\")\n",
    );

    assert_eq!(sb.run(&["allow"]).status.code(), Some(0));

    let fail_out = sb.run(&["sync"]);
    assert_eq!(fail_out.status.code(), Some(1));
    assert!(stderr_str(&fail_out).contains("exit code 7"));

    let fail_json = sb.run(&["sync", "--json"]);
    assert_eq!(fail_json.status.code(), Some(1));
    let fail_val: Value = serde_json::from_slice(&fail_json.stdout).unwrap();
    assert_eq!(fail_val["error"], "command_failed");
    assert_eq!(fail_val["failures"][0]["status"], 7);

    // No cache file was written.
    assert_eq!(sb.run(&["check"]).status.code(), Some(1));
}

#[test]
fn missing_cache_declaration_with_command_exits_two() {
    let sb = CliSandbox::new("missing_cache_decl");
    sb.write("vault.config.tmt", "::kind(config)\n");
    sb.write("doc.tmt", "Out: $cache.command(\"echo hi\")\n");

    let out = sb.run(&["check"]);
    assert_eq!(out.status.code(), Some(2));
}
