//! Vault discovery and AST collection of `$cache.command(...)` requests.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use tomet_cache::LocatedCacheRequest;
use tomet_config::Config;

use crate::CoreError;

/// A source location in a `.tmt` or `.ctmt` document referencing a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommandSite {
    /// Vault-relative document path using `/` separators.
    pub path: String,
    /// Byte offset where the `cache.command(...)` call starts.
    pub span_start: usize,
    /// Byte offset where the `cache.command(...)` call ends.
    pub span_end: usize,
}

/// A deduplicated `$cache.command(...)` target collected from vault documents.
///
/// Deduplication key is `(local, key)`:
/// - Identical `(local, key)` across multiple call sites shares a single
///   `<cache_dir>/command/<sha256>.cache.ctmt` entry.
/// - Declared `inputs` across multiple call sites for the same `(local, key)`
///   are normalized to vault-relative `/` paths and merged as a sorted,
///   deduplicated list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommandTarget {
    /// Raw command string (cache key).
    pub key: String,
    /// Lowercase 64-character SHA-256 hex digest of `key`.
    pub hash: String,
    /// Whether `local: true` was specified on the cache request.
    pub local: bool,
    /// Merged, sorted, deduplicated vault-relative input file paths.
    pub inputs: Vec<String>,
    /// Target `.cache.ctmt` path on disk.
    pub cache_path: PathBuf,
    /// Source document sites referencing this command.
    pub sites: Vec<CommandSite>,
}

/// Discovered vault state and collected command requests for a target path.
#[derive(Debug)]
pub struct VaultContext {
    /// Discovered vault root directory (or fallback directory when no `vault.config.tmt` exists).
    pub vault_root: PathBuf,
    /// Canonicalized vault root path (used for vault ID, trust keys, and symlink checks).
    pub canonical_root: PathBuf,
    /// Resolved vault configuration.
    pub config: Config,
    /// Resolved shared cache directory (`::cache(dir: ...)`), if declared.
    pub shared_cache_dir: Option<PathBuf>,
    /// Resolved local cache directory (`::cache(local: true)`), if enabled.
    pub local_cache_dir: Option<PathBuf>,
    /// Deduplicated command targets found within the requested `path` scope.
    pub commands: Vec<CommandTarget>,
    /// All `(local, hash)` pairs referenced anywhere in the vault (used for orphan detection).
    pub all_vault_hashes: HashSet<(bool, String)>,
}

struct Accumulator {
    inputs: BTreeSet<String>,
    sites: Vec<CommandSite>,
}

/// Discovers the vault governing `path`, scans `.tmt` and `.ctmt` documents,
/// and extracts all `$cache.command(...)` requests.
///
/// If `::cache` is not declared and no `$cache.command(...)` exists anywhere in
/// scope, returns an empty [`VaultContext`] without error. If `$cache.command(...)`
/// is present without the required `::cache(dir: ...)` or `::cache(local: true)`
/// declaration, returns [`CoreError::Config`].
pub fn collect_vault(path: &Path) -> Result<VaultContext, CoreError> {
    if !path.exists() {
        return Err(CoreError::PathNotFound(path.to_path_buf()));
    }

    let (config, vault_root) = tomet_load_config::find_config_file(path)
        .map(|(cfg, _, root)| (cfg, root))
        .unwrap_or_else(|| {
            let root = if path.is_file() {
                path.parent().unwrap_or(Path::new(".")).to_path_buf()
            } else {
                path.to_path_buf()
            };
            (Config::default(), root)
        });

    let canonical_root = fs::canonicalize(&vault_root).unwrap_or_else(|_| vault_root.clone());
    let canonical_target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());

    let all_vault_files =
        tomet_indexer::collect_tm_and_ctmt_files_with_config(&vault_root, &config, &vault_root);
    let scope_files = if canonical_target == canonical_root {
        all_vault_files.clone()
    } else {
        tomet_indexer::collect_tm_and_ctmt_files_with_config(path, &config, &vault_root)
    };

    let scope_set: HashSet<PathBuf> = scope_files
        .iter()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();

    let mut parsed_cache: HashMap<PathBuf, Vec<LocatedCacheRequest>> = HashMap::new();
    let mut all_vault_hashes = HashSet::new();
    let mut any_shared = false;
    let mut any_local = false;

    for file_path in all_vault_files.iter().chain(scope_files.iter()) {
        let canon = fs::canonicalize(file_path).unwrap_or_else(|_| file_path.clone());
        if parsed_cache.contains_key(&canon) {
            continue;
        }
        let reqs = extract_command_requests(file_path)?;
        for located in &reqs {
            if located.request.local {
                any_local = true;
            } else {
                any_shared = true;
            }
            let hash = tomet_cache::key_hash(&located.request.key);
            all_vault_hashes.insert((located.request.local, hash));
        }
        parsed_cache.insert(canon, reqs);
    }

    let shared_cache_dir = if any_shared
        || config
            .cache
            .dir
            .as_deref()
            .is_some_and(|d| !d.is_empty())
    {
        Some(
            tomet_load::resolve_cache_dir(&vault_root, &config.cache, false)
                .map_err(CoreError::Config)?,
        )
    } else {
        None
    };

    let local_cache_dir = if any_local || config.cache.local {
        Some(
            tomet_load::resolve_cache_dir(&vault_root, &config.cache, true)
                .map_err(CoreError::Config)?,
        )
    } else {
        None
    };

    let mut grouped: BTreeMap<(bool, String), Accumulator> = BTreeMap::new();
    for file_path in &scope_files {
        let canon = fs::canonicalize(file_path).unwrap_or_else(|_| file_path.clone());
        let Some(reqs) = parsed_cache.get(&canon) else {
            continue;
        };
        let rel_doc = display_vault_relative(&vault_root, &canonical_root, file_path, &canon);
        for located in reqs {
            let entry = grouped
                .entry((located.request.local, located.request.key.clone()))
                .or_insert_with(|| Accumulator {
                    inputs: BTreeSet::new(),
                    sites: Vec::new(),
                });
            for raw_input in &located.request.inputs {
                let normalized = normalize_vault_relative_input(raw_input).map_err(|reason| {
                    CoreError::InvalidInputPath {
                        input: raw_input.clone(),
                        reason,
                    }
                })?;
                entry.inputs.insert(normalized);
            }
            entry.sites.push(CommandSite {
                path: rel_doc.clone(),
                span_start: located.span.start,
                span_end: located.span.end,
            });
        }
    }

    // Also include files in scope_set only to keep unused warning away if needed;
    // scope_files already determines the exact scope.
    let _ = scope_set;

    let commands = grouped
        .into_iter()
        .map(|((local, key), acc)| {
            let hash = tomet_cache::key_hash(&key);
            let base = if local {
                local_cache_dir
                    .as_ref()
                    .expect("local cache dir validated when local command present")
            } else {
                shared_cache_dir
                    .as_ref()
                    .expect("shared cache dir validated when shared command present")
            };
            let cache_path = base.join(tomet_cache::entry_rel_path("command", &key));
            CommandTarget {
                key,
                hash,
                local,
                inputs: acc.inputs.into_iter().collect(),
                cache_path,
                sites: acc.sites,
            }
        })
        .collect();

    Ok(VaultContext {
        vault_root,
        canonical_root,
        config,
        shared_cache_dir,
        local_cache_dir,
        commands,
        all_vault_hashes,
    })
}

fn extract_command_requests(path: &Path) -> Result<Vec<LocatedCacheRequest>, CoreError> {
    let src = fs::read_to_string(path).map_err(|source| CoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let is_ctmt = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("ctmt"));

    let all = if is_ctmt {
        let doc = tomet_ast_parser::parse_data_file(&src).map_err(|err| CoreError::Parse {
            path: path.to_path_buf(),
            message: err.to_string(),
        })?;
        tomet_cache::collect_cache_requests_from_data_file(&doc)
    } else {
        let doc = tomet_ast_parser::parse_file(&src).map_err(|err| CoreError::Parse {
            path: path.to_path_buf(),
            message: err.to_string(),
        })?;
        tomet_cache::collect_cache_requests(&doc)
    };

    Ok(all
        .into_iter()
        .filter(|req| req.request.kind == "command")
        .collect())
}

fn display_vault_relative(
    vault_root: &Path,
    canonical_root: &Path,
    file_path: &Path,
    canonical_file: &Path,
) -> String {
    let rel = canonical_file
        .strip_prefix(canonical_root)
        .or_else(|_| file_path.strip_prefix(vault_root))
        .unwrap_or(file_path);
    rel.to_string_lossy().replace('\\', "/")
}

/// Normalizes a declared `inputs` path string and rejects absolute paths or
/// parent traversal escaping the vault root.
pub(crate) fn normalize_vault_relative_input(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("input path must not be empty".to_string());
    }
    if raw.starts_with('/') || raw.starts_with('\\') || Path::new(raw).is_absolute() {
        return Err("input path must be relative to the vault root".to_string());
    }
    let slash_normalized = raw.replace('\\', "/");
    let mut parts: Vec<String> = Vec::new();
    for comp in Path::new(&slash_normalized).components() {
        match comp {
            Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err("input path escapes the vault root".to_string());
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err("input path must be relative to the vault root".to_string());
            }
        }
    }
    if parts.is_empty() {
        return Err("input path refers to the vault root directory, not a file".to_string());
    }
    Ok(parts.join("/"))
}
