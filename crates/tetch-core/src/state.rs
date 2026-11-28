//! Input file hashing, `.cache.ctmt` state inspection, and orphan discovery.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};
use tomet_ast::{Tuple, Value};
use tomet_cache::CacheEntry;
use tomet_scalar::Scalar;

use crate::CoreError;
use crate::collect::{CommandTarget, normalize_vault_relative_input};
use crate::trust::write_atomic;

/// Validation status of a referenced `$cache.command(...)` entry on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EntryStatus {
    /// Cache file exists, parses cleanly with matching key, and all declared inputs match.
    Ok,
    /// No `.cache.ctmt` file exists at the expected path.
    Missing,
    /// Cache file exists, but declared `inputs` changed or are missing.
    Stale {
        /// Human-readable reason explaining why the entry is stale.
        reason: String,
    },
    /// Cache file exists, but could not be read or failed `.cache.ctmt` validation.
    Corrupt {
        /// Human-readable reason explaining the corruption.
        reason: String,
    },
}

/// An unreferenced `.cache.ctmt` file inside an enabled `command/` cache directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrphanEntry {
    /// Full path to the orphaned `.cache.ctmt` file.
    pub path: PathBuf,
    /// Filename stem before `.cache.ctmt` (typically the 64-char SHA-256 hex digest).
    pub hash: String,
    /// Whether this orphan resides in the local cache directory (`true`) or shared directory (`false`).
    pub local: bool,
    /// Extracted `key` from the `.cache.ctmt` file if readable and valid.
    pub key: Option<String>,
}

/// Resolves a vault-relative `input` path safely inside `vault_root`, rejecting
/// path traversal and symlinks escaping `canonical_root`.
pub(crate) fn resolve_input_path(
    vault_root: &Path,
    canonical_root: &Path,
    input: &str,
) -> Result<PathBuf, CoreError> {
    let normalized =
        normalize_vault_relative_input(input).map_err(|reason| CoreError::InvalidInputPath {
            input: input.to_string(),
            reason,
        })?;
    let path = vault_root.join(&normalized);
    if path.exists() {
        let canonical_target = fs::canonicalize(&path).map_err(|source| CoreError::Io {
            path: path.clone(),
            source,
        })?;
        if !canonical_target.starts_with(canonical_root) {
            return Err(CoreError::InvalidInputPath {
                input: input.to_string(),
                reason: "symlink target escapes the vault root".to_string(),
            });
        }
    }
    Ok(path)
}

/// Computes the lowercase 64-char SHA-256 hex digest of an input file's contents.
pub(crate) fn hash_input_file(
    vault_root: &Path,
    canonical_root: &Path,
    input: &str,
) -> Result<String, CoreError> {
    let path = resolve_input_path(vault_root, canonical_root, input)?;
    sha256_file_hex(&path).map_err(|source| CoreError::MissingInput {
        input: input.to_string(),
        path,
        source,
    })
}

fn sha256_file_hex(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

/// Inspects the on-disk `.cache.ctmt` entry and declared `inputs` for `target`.
pub(crate) fn inspect_entry(
    target: &CommandTarget,
    vault_root: &Path,
    canonical_root: &Path,
) -> Result<EntryStatus, CoreError> {
    // Validate declared input paths up front so traversal/symlink errors surface
    // even when the cache entry is missing.
    for input in &target.inputs {
        let _ = resolve_input_path(vault_root, canonical_root, input)?;
    }

    let src = match fs::read_to_string(&target.cache_path) {
        Ok(src) => src,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(EntryStatus::Missing),
        Err(err) => {
            return Ok(EntryStatus::Corrupt {
                reason: format!("failed to read cache entry: {err}"),
            });
        }
    };

    let entry = match tomet_cache::parse_cache_entry(&src, Some(&target.key)) {
        Ok(entry) => entry,
        Err(err) => {
            return Ok(EntryStatus::Corrupt {
                reason: err.to_string(),
            });
        }
    };

    let recorded_inputs = match extract_recorded_inputs(entry.meta.as_ref()) {
        Ok(map) => map,
        Err(reason) => return Ok(EntryStatus::Stale { reason }),
    };

    if recorded_inputs.len() != target.inputs.len()
        || !target
            .inputs
            .iter()
            .all(|input| recorded_inputs.contains_key(input))
    {
        return Ok(EntryStatus::Stale {
            reason: "declared inputs list changed".to_string(),
        });
    }

    for (input, recorded_hash) in &recorded_inputs {
        match hash_input_file(vault_root, canonical_root, input) {
            Ok(current_hash) => {
                if &current_hash != recorded_hash {
                    return Ok(EntryStatus::Stale {
                        reason: format!("input `{input}` changed"),
                    });
                }
            }
            Err(CoreError::MissingInput { source, .. }) => {
                return Ok(EntryStatus::Stale {
                    reason: format!("input `{input}` is missing or unreadable: {source}"),
                });
            }
            Err(other) => return Err(other),
        }
    }

    Ok(EntryStatus::Ok)
}

fn extract_recorded_inputs(meta: Option<&Value>) -> Result<BTreeMap<String, String>, String> {
    let Some(meta_val) = meta else {
        return Ok(BTreeMap::new());
    };
    let Value::Tuple(meta_tuple) = meta_val else {
        return Err("cache `meta` field is not a tuple".to_string());
    };
    let Some(inputs_val) = meta_tuple.get("inputs") else {
        return Ok(BTreeMap::new());
    };
    let Value::Tuple(inputs_tuple) = inputs_val else {
        return Err("cache `meta.inputs` field is not a tuple".to_string());
    };

    let mut out = BTreeMap::new();
    let mut unnamed_idx = 0usize;
    for entry in inputs_tuple.entries() {
        let key = match entry.name() {
            Some(name) => name.to_string(),
            None => {
                let idx = unnamed_idx;
                unnamed_idx += 1;
                idx.to_string()
            }
        };
        let Value::Scalar(Scalar::Text(digest)) = entry.value() else {
            return Err(format!(
                "cache `meta.inputs` entry `{key}` is not a string digest"
            ));
        };
        out.insert(key, digest.clone());
    }
    Ok(out)
}

/// Scans enabled shared and local `<cache_dir>/command/*.cache.ctmt` directories
/// for files not referenced by any command in `referenced_hashes`.
pub(crate) fn find_orphans(
    shared_cache_dir: Option<&Path>,
    local_cache_dir: Option<&Path>,
    referenced_hashes: &HashSet<(bool, String)>,
) -> Result<Vec<OrphanEntry>, CoreError> {
    let mut orphans = Vec::new();
    for (local, maybe_base) in [(false, shared_cache_dir), (true, local_cache_dir)] {
        let Some(base) = maybe_base else {
            continue;
        };
        let command_dir = base.join("command");
        let entries = match fs::read_dir(&command_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(CoreError::Io {
                    path: command_dir,
                    source,
                });
            }
        };

        for entry_res in entries {
            let entry = entry_res.map_err(|source| CoreError::Io {
                path: command_dir.clone(),
                source,
            })?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|source| CoreError::Io {
                path: path.clone(),
                source,
            })?;
            if !file_type.is_file() {
                continue;
            }
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(stem) = file_name.strip_suffix(".cache.ctmt") else {
                continue;
            };
            let hash = stem.to_string();
            if !referenced_hashes.contains(&(local, hash.clone())) {
                let key = fs::read_to_string(&path)
                    .ok()
                    .and_then(|src| tomet_cache::parse_cache_entry(&src, None).ok())
                    .map(|parsed| parsed.key);
                orphans.push(OrphanEntry {
                    path,
                    hash,
                    local,
                    key,
                });
            }
        }
    }

    orphans.sort_by(|a, b| a.local.cmp(&b.local).then_with(|| a.path.cmp(&b.path)));
    Ok(orphans)
}

/// Formats and atomically writes a `.cache.ctmt` entry to `cache_path`.
pub(crate) fn write_cache_entry(
    cache_path: &Path,
    key: &str,
    stdout: String,
    input_hashes: BTreeMap<String, String>,
) -> Result<(), CoreError> {
    let meta = if input_hashes.is_empty() {
        None
    } else {
        let input_pairs = input_hashes
            .into_iter()
            .map(|(path, digest)| (path, Value::Scalar(Scalar::Text(digest))));
        Some(Value::Tuple(Tuple::from_named([(
            "inputs".to_string(),
            Value::Tuple(Tuple::from_named(input_pairs)),
        )])))
    };

    let entry = CacheEntry {
        key: key.to_string(),
        value: Value::Scalar(Scalar::Text(stdout)),
        meta,
    };
    let formatted = tomet_cache::format_cache_entry(&entry);

    if let Some(parent) = cache_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| CoreError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    write_atomic(cache_path, formatted.as_bytes()).map_err(|source| CoreError::Io {
        path: cache_path.to_path_buf(),
        source,
    })
}
