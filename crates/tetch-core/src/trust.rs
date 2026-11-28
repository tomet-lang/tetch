//! Machine-local trust database (`$XDG_DATA_HOME/tetch/trust.json`).
//!
//! Commands embedded in `.tmt` / `.ctmt` documents are untrusted by default so
//! pulling a repository never silently executes arbitrary shell commands. Trust
//! is stored out-of-band on the local machine and keyed by
//! `(canonical_vault_root, command_string)`.

use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::CoreError;

/// Current schema version for `trust.json`.
pub const TRUST_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    TRUST_SCHEMA_VERSION
}

/// Trust state of a command within a specific vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustState {
    /// Command has not been reviewed yet (or was reset via `untrust`).
    #[default]
    Untrusted,
    /// Command is explicitly permitted to execute during `tetch sync`.
    Allowed,
    /// Command is explicitly blocked from execution.
    Denied,
}

impl TrustState {
    /// Lowercase canonical string (`"untrusted"`, `"allowed"`, `"denied"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Allowed => "allowed",
            Self::Denied => "denied",
        }
    }
}

impl fmt::Display for TrustState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persistent machine-local trust database stored at `$XDG_DATA_HOME/tetch/trust.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustDb {
    /// Schema version of `trust.json`.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Mapping from canonical vault root string -> command string -> trust state.
    #[serde(default)]
    pub vaults: BTreeMap<String, BTreeMap<String, TrustState>>,
}

impl Default for TrustDb {
    fn default() -> Self {
        Self {
            schema_version: TRUST_SCHEMA_VERSION,
            vaults: BTreeMap::new(),
        }
    }
}

/// Resolves the path to the machine-local `trust.json` file.
///
/// Precedence:
/// 1. `$TETCH_DATA_DIR/trust.json` if `TETCH_DATA_DIR` is set and non-empty.
/// 2. `$XDG_DATA_HOME/tetch/trust.json` if `XDG_DATA_HOME` is set and non-empty.
/// 3. `$HOME/.local/share/tetch/trust.json` if `HOME` is set and non-empty.
/// 4. Platform data directory via `directories::ProjectDirs`.
pub fn default_trust_path() -> Option<PathBuf> {
    if let Some(dir) = env::var_os("TETCH_DATA_DIR")
        && !dir.is_empty()
    {
        return Some(PathBuf::from(dir).join("trust.json"));
    }
    if let Some(xdg) = env::var_os("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("tetch").join("trust.json"));
    }
    if let Some(home) = env::var_os("HOME")
        && !home.is_empty()
    {
        return Some(
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("tetch")
                .join("trust.json"),
        );
    }
    directories::ProjectDirs::from("", "", "tetch")
        .map(|dirs| dirs.data_local_dir().join("trust.json"))
}

/// Returns the canonical string key for `vault_root`.
pub fn canonical_vault_key(vault_root: &Path) -> String {
    let canonical = fs::canonicalize(vault_root).unwrap_or_else(|_| vault_root.to_path_buf());
    canonical.to_string_lossy().into_owned()
}

impl TrustDb {
    /// Loads the trust database from [`default_trust_path`], returning an empty
    /// database if `trust.json` does not exist yet.
    pub fn load() -> Result<Self, CoreError> {
        let path = default_trust_path().ok_or(CoreError::TrustPathUnavailable)?;
        Self::load_from(&path)
    }

    /// Loads the trust database from `path`, returning an empty database if the
    /// file does not exist.
    pub fn load_from(path: &Path) -> Result<Self, CoreError> {
        match fs::read_to_string(path) {
            Ok(content) => serde_json::from_str(&content).map_err(|source| CoreError::TrustParse {
                path: path.to_path_buf(),
                source,
            }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(source) => Err(CoreError::TrustIo {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    /// Saves the trust database atomically to [`default_trust_path`].
    pub fn save(&self) -> Result<PathBuf, CoreError> {
        let path = default_trust_path().ok_or(CoreError::TrustPathUnavailable)?;
        self.save_to(&path)?;
        Ok(path)
    }

    /// Saves the trust database atomically to `path` (creates parent directories,
    /// writes a sibling temporary file, and renames).
    pub fn save_to(&self, path: &Path) -> Result<(), CoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| CoreError::TrustIo {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let mut json =
            serde_json::to_string_pretty(self).expect("TrustDb serialization cannot fail");
        json.push('\n');
        write_atomic(path, json.as_bytes()).map_err(|source| CoreError::TrustIo {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Returns the trust status of `command` in `vault_root` (absent = [`TrustState::Untrusted`]).
    pub fn status(&self, vault_root: &Path, command: &str) -> TrustState {
        let vault_key = canonical_vault_key(vault_root);
        self.vaults
            .get(&vault_key)
            .and_then(|cmds| cmds.get(command))
            .copied()
            .unwrap_or(TrustState::Untrusted)
    }

    /// Marks `command` as [`TrustState::Allowed`] for `vault_root`.
    pub fn allow(&mut self, vault_root: &Path, command: &str) {
        self.set_state(vault_root, command, TrustState::Allowed);
    }

    /// Marks `command` as [`TrustState::Denied`] for `vault_root`.
    pub fn deny(&mut self, vault_root: &Path, command: &str) {
        self.set_state(vault_root, command, TrustState::Denied);
    }

    /// Resets `command` for `vault_root` to [`TrustState::Untrusted`], removing
    /// the entry from `trust.json`.
    pub fn untrust(&mut self, vault_root: &Path, command: &str) {
        self.set_state(vault_root, command, TrustState::Untrusted);
    }

    /// Sets the [`TrustState`] of `command` in `vault_root`.
    pub fn set_state(&mut self, vault_root: &Path, command: &str, state: TrustState) {
        let vault_key = canonical_vault_key(vault_root);
        match state {
            TrustState::Untrusted => {
                if let Some(cmds) = self.vaults.get_mut(&vault_key) {
                    cmds.remove(command);
                    if cmds.is_empty() {
                        self.vaults.remove(&vault_key);
                    }
                }
            }
            TrustState::Allowed | TrustState::Denied => {
                self.vaults
                    .entry(vault_key)
                    .or_default()
                    .insert(command.to_string(), state);
            }
        }
    }
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tmp");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{file_name}.{}.{nanos}.{seq}.tmp",
        std::process::id()
    ));

    fs::write(&tmp_path, bytes)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}
