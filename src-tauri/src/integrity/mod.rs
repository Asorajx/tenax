// Integrity Watch: saves the fingerprint of every file in a folder to a list the user keeps, and
// later shows what was changed, added or removed. It reads the folder, writes only that list and
// sends nothing.
//
// scan.rs      reads a folder and compares two lists, with no interface code
// this file    opens the Windows pickers and words the result

pub(crate) mod scan;

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::finding::{Finding, Status, Step, Verdict, count_of, detail};
use scan::{Change, Snapshot};

#[derive(Serialize)]
pub struct IntegrityReport {
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub changes: Vec<Change>,
    pub folder: String,
    // When the list was made, in seconds since 1970.
    pub taken: u64,
}

fn report(
    status: Status,
    headline: String,
    details: Vec<(&str, String)>,
    snapshot: &Snapshot,
    folder: &Path,
    changes: Vec<Change>,
    step: Step,
) -> IntegrityReport {
    let finding = Finding {
        id: "integrity".to_string(),
        status,
        title: "Folder fingerprints".to_string(),
        summary: headline.clone(),
        checked: "I read each file and worked out its SHA-256 fingerprint.".to_string(),
        why: "A file's fingerprint changes if even one byte does, so comparing them shows \
              tampering, damage or an unexpected update."
            .to_string(),
        action: (status == Status::Warning).then(|| {
            "Check that you or a program you trust made these changes. If not, restore the files \
             from a backup and scan the PC."
                .to_string()
        }),
        details: details
            .into_iter()
            .map(|(label, value)| detail(label, value))
            .collect(),
        steps: vec![step],
        urls: Vec::new(),
        note: Some(
            "This shows that something changed, not who changed it or whether it is harmful. \
             Anyone who can change the saved list can hide a change, so keep it where others \
             cannot."
                .to_string(),
        ),
    };
    IntegrityReport {
        verdict: Verdict {
            status,
            headline,
            detail: String::new(),
        },
        findings: vec![finding],
        changes,
        folder: folder.display().to_string(),
        taken: snapshot.taken,
    }
}

fn step(snapshot: &Snapshot, started: std::time::Instant) -> Step {
    Step::new(
        "Fingerprinted the folder",
        "Read every file in the folder and its subfolders",
        "SHA-256 of each file; links and online-only files are not opened",
        count_of(snapshot.files.len(), "file"),
        started,
    )
}

// Saves a new list for the folder to the chosen file.
fn save(folder: &Path, to: &Path) -> Result<IntegrityReport, String> {
    let started = std::time::Instant::now();
    let snapshot = scan::snapshot(folder, to)?;
    let text = serde_json::to_string(&snapshot).map_err(|_| "Tenax could not write the list.")?;
    std::fs::write(to, text).map_err(|error| format!("The list was not saved. {error}"))?;

    let unread = snapshot
        .files
        .values()
        .filter(|file| file.sha256.is_none())
        .count();
    let mut details = vec![("Files", snapshot.files.len().to_string())];
    if unread > 0 {
        details.push(("Not read", unread.to_string()));
    }
    let step = step(&snapshot, started);
    Ok(report(
        if unread > 0 {
            Status::Limited
        } else {
            Status::Info
        },
        format!(
            "Saved fingerprints of {}",
            count_of(snapshot.files.len(), "file")
        ),
        details,
        &snapshot,
        folder,
        Vec::new(),
        step,
    ))
}

// Compares the folder with a saved list. Without a folder, the one named in the list is used.
fn compare(list: &Path, folder: Option<PathBuf>) -> Result<IntegrityReport, String> {
    let started = std::time::Instant::now();
    let old = scan::load(list)?;
    let folder = match folder {
        Some(folder) => folder,
        None => scan::folder(&old.folder)?,
    };
    let new = scan::snapshot(&folder, list)?;
    let changes = scan::compare(&old, &new);

    let count = |kind| changes.iter().filter(|change| change.kind == kind).count();
    let (changed, added, removed, unread) = (
        count("changed"),
        count("added"),
        count("removed"),
        count("unread"),
    );
    let different = changed + added + removed;
    let (status, headline) = if different > 0 {
        (
            Status::Warning,
            format!("{} different", count_of(different, "file")),
        )
    } else if unread > 0 {
        (
            Status::Limited,
            format!("{} could not be compared", count_of(unread, "file")),
        )
    } else {
        (Status::Ok, "Nothing has changed".to_string())
    };
    let details = vec![
        ("Changed", changed.to_string()),
        ("Added", added.to_string()),
        ("Removed", removed.to_string()),
        ("Not compared", unread.to_string()),
        ("List made from", old.folder.clone()),
    ];
    let step = step(&new, started);
    Ok(report(
        status, headline, details, &old, &folder, changes, step,
    ))
}

#[cfg(windows)]
fn owner(window: &tauri::WebviewWindow) -> Result<isize, String> {
    Ok(window
        .hwnd()
        .map_err(|_| "Tenax could not open the file picker.")?
        .0 as isize)
}

// Called from the interface with invoke("save_snapshot"). Returns nothing if the picker is closed.
#[cfg(windows)]
#[tauri::command]
pub async fn save_snapshot(
    window: tauri::WebviewWindow,
    folder: String,
) -> Result<Option<IntegrityReport>, String> {
    let owner = owner(&window)?;
    tauri::async_runtime::spawn_blocking(move || {
        let folder = scan::folder(&folder)?;
        let Some(to) =
            crate::file_check::windows::save_as(owner, "fingerprints.json", Some("json"), true)?
        else {
            return Ok(None);
        };
        save(&folder, &to).map(Some)
    })
    .await
    .map_err(|_| "Tenax could not save the list.".to_string())?
}

// Called from the interface with invoke("compare_snapshot").
#[cfg(windows)]
#[tauri::command]
pub async fn compare_snapshot(
    window: tauri::WebviewWindow,
    folder: String,
) -> Result<Option<IntegrityReport>, String> {
    let owner = owner(&window)?;
    tauri::async_runtime::spawn_blocking(move || {
        let folder = (!folder.trim().is_empty())
            .then(|| scan::folder(&folder))
            .transpose()?;
        let Some(list) = crate::file_check::windows::choose(owner)? else {
            return Ok(None);
        };
        compare(&list, folder).map(Some)
    })
    .await
    .map_err(|_| "Tenax could not compare the folder.".to_string())?
}

#[cfg(not(windows))]
#[tauri::command]
pub async fn save_snapshot(folder: String) -> Result<Option<IntegrityReport>, String> {
    let _ = folder;
    Err("Integrity Watch only runs on Windows.".to_string())
}

#[cfg(not(windows))]
#[tauri::command]
pub async fn compare_snapshot(folder: String) -> Result<Option<IntegrityReport>, String> {
    let _ = folder;
    Err("Integrity Watch only runs on Windows.".to_string())
}

// =========================
// Tests
// =========================

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn a_saved_list_shows_what_happened_to_the_folder() {
        let root = std::env::temp_dir().join(format!("tenax-integrity-{}", std::process::id()));
        let folder = root.join("watched");
        std::fs::create_dir_all(folder.join("inner")).unwrap();
        std::fs::write(folder.join("same.txt"), "same").unwrap();
        std::fs::write(folder.join("edit.txt"), "before").unwrap();
        std::fs::write(folder.join("inner").join("gone.txt"), "gone").unwrap();

        // The list sits inside the watched folder, and is never counted as part of it.
        let list = folder.join("list.json");
        assert_eq!(save(&folder, &list).unwrap().verdict.status, Status::Info);
        assert_eq!(compare(&list, None).unwrap().verdict.status, Status::Ok);

        std::fs::write(folder.join("edit.txt"), "after!").unwrap();
        std::fs::remove_file(folder.join("inner").join("gone.txt")).unwrap();
        std::fs::write(folder.join("new.txt"), "new").unwrap();

        let found = compare(&list, Some(folder.clone())).unwrap();
        let kinds: Vec<_> = found
            .changes
            .iter()
            .map(|change| (change.path.as_str(), change.kind))
            .collect();
        assert_eq!(
            kinds,
            [
                ("edit.txt", "changed"),
                (r"inner\gone.txt", "removed"),
                ("new.txt", "added")
            ]
        );
        assert_eq!(found.verdict.status, Status::Warning);

        std::fs::write(&list, "not a list").unwrap();
        assert!(compare(&list, None).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
