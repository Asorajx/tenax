// Reads a folder into a list of fingerprints, and compares two lists.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const FORMAT: &str = "tenax-fingerprints-1";

// shortcut: fixed limits and no progress bar or cancel, add them if larger folders are needed.
const MAX_FILES: usize = 20_000;
const MAX_BYTES: u64 = 4_000_000_000;
const MAX_LIST: u64 = 20_000_000;

#[derive(Serialize, Deserialize)]
pub struct Print {
    pub size: u64,
    // None when the file could not be read.
    pub sha256: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct Snapshot {
    format: String,
    pub folder: String,
    pub taken: u64,
    // Paths are relative to the folder.
    pub files: BTreeMap<String, Print>,
}

#[derive(Serialize, Debug)]
pub struct Change {
    pub path: String,
    // "changed", "added", "removed" or "unread".
    pub kind: &'static str,
}

// A folder on this PC.
#[cfg(windows)]
pub fn folder(text: &str) -> Result<PathBuf, String> {
    let path = crate::permissions::reader::local_path(text.trim().trim_matches('"'))?;
    if !path.is_dir() {
        return Err("That is not a folder.".to_string());
    }
    Ok(path)
}

// Files kept only online would be downloaded just by opening them, so they are left alone.
#[cfg(windows)]
pub(crate) fn online_only(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    // The offline, recall-on-open and recall-on-read attributes.
    metadata.file_attributes() & (0x1000 | 0x0004_0000 | 0x0040_0000) != 0
}

#[cfg(not(windows))]
pub(crate) fn online_only(_: &std::fs::Metadata) -> bool {
    false
}

fn fingerprint(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut block = vec![0; 65536];
    loop {
        let read = file.read(&mut block)?;
        if read == 0 {
            break;
        }
        hash.update(&block[..read]);
    }
    Ok(hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

// Every file under the folder. The list file itself is skipped.
pub fn snapshot(root: &Path, skip: &Path) -> Result<Snapshot, String> {
    let mut files = BTreeMap::new();
    let mut total = 0;
    let mut waiting = vec![root.to_path_buf()];
    let skip = skip.to_string_lossy().to_lowercase();

    while let Some(folder) = waiting.pop() {
        let entries = match std::fs::read_dir(&folder) {
            Ok(entries) => entries,
            Err(error) if folder == root => {
                return Err(format!("That folder could not be read. {error}"));
            }
            // A folder that is closed to this user is listed as one thing not read.
            Err(_) => {
                files.insert(
                    relative(root, &folder) + "\\",
                    Print {
                        size: 0,
                        sha256: None,
                    },
                );
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            // Links and junctions are not followed, so the scan stays inside the folder.
            if kind.is_symlink() || path.to_string_lossy().to_lowercase() == skip {
                continue;
            }
            if kind.is_dir() {
                waiting.push(path);
                continue;
            }
            let metadata = entry.metadata().ok();
            let size = metadata.as_ref().map_or(0, std::fs::Metadata::len);
            let sha256 = match &metadata {
                Some(metadata) if !online_only(metadata) => {
                    total += size;
                    if total > MAX_BYTES {
                        return Err(
                            "That folder holds more than 4 GB. Choose a smaller one.".into()
                        );
                    }
                    fingerprint(&path).ok()
                }
                _ => None,
            };
            files.insert(relative(root, &path), Print { size, sha256 });
            if files.len() > MAX_FILES {
                return Err(
                    "That folder holds more than 20,000 files. Choose a smaller one.".into(),
                );
            }
        }
    }

    Ok(Snapshot {
        format: FORMAT.to_string(),
        folder: root.display().to_string(),
        taken: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs()),
        files,
    })
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

// Reads a saved list. Its paths are only compared as text, never opened.
pub fn load(path: &Path) -> Result<Snapshot, String> {
    let wrong = || "That file is not a list saved by Integrity Watch.".to_string();
    let mut text = String::new();
    File::open(path)
        .and_then(|file| file.take(MAX_LIST).read_to_string(&mut text))
        .map_err(|_| wrong())?;
    let snapshot: Snapshot = serde_json::from_str(&text).map_err(|_| wrong())?;
    if snapshot.format != FORMAT {
        return Err(wrong());
    }
    Ok(snapshot)
}

pub fn compare(old: &Snapshot, new: &Snapshot) -> Vec<Change> {
    let mut changes = BTreeMap::new();
    for (path, before) in &old.files {
        let kind = match new.files.get(path) {
            None => "removed",
            Some(after) => match (&before.sha256, &after.sha256) {
                (Some(a), Some(b)) if a == b => continue,
                (Some(_), Some(_)) => "changed",
                _ if before.size != after.size => "changed",
                _ => "unread",
            },
        };
        changes.insert(path, kind);
    }
    for path in new
        .files
        .keys()
        .filter(|path| !old.files.contains_key(*path))
    {
        changes.insert(path, "added");
    }
    changes
        .into_iter()
        .map(|(path, kind)| Change {
            path: path.clone(),
            kind,
        })
        .collect()
}
