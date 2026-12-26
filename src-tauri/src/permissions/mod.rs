// Permissions: who can read or change a folder or file. It only reads the access list Windows
// keeps with it, changes nothing and sends nothing. Startup & Services uses the same reading to
// find programs that any user could replace.
//
// reader.rs    reads the access list from Windows
// this file    turns it into words and warnings, with no Windows code in the rules

#[cfg(windows)]
pub(crate) mod reader;

use serde::Serialize;

use crate::finding::{Finding, Status, Step, Verdict, detail, join_names};

// One line of an access list.
#[derive(Clone, Debug)]
pub struct Entry {
    // The account's identifier, such as S-1-5-32-545.
    pub sid: String,
    pub name: String,
    pub allow: bool,
    pub mask: u32,
    pub flags: u8,
}

pub struct Access {
    pub owner: String,
    // None means there is no list at all, which lets everyone do anything.
    pub entries: Option<Vec<Entry>>,
}

// Flags on an entry.
const PASSES_TO_FILES: u8 = 0x01;
const PASSES_TO_FOLDERS: u8 = 0x02;
const ONLY_INSIDE: u8 = 0x08;
const INHERITED: u8 = 0x10;

// Rights in an access mask.
const ADD_FILE: u32 = 0x2;
const APPEND: u32 = 0x4;
const DELETE_INSIDE: u32 = 0x40;
const DELETE: u32 = 0x0001_0000;
const CHANGE_LIST: u32 = 0x0004_0000;
const TAKE_OWNERSHIP: u32 = 0x0008_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_EXECUTE: u32 = 0x2000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_READ: u32 = 0x8000_0000;

const FULL: u32 = 0x001F_01FF;
const MODIFY: u32 = 0x0013_01BF;
const READ_RUN: u32 = 0x0012_00A9;
const READ: u32 = 0x0012_0089;
const WRITE: u32 = 0x0012_0116;

// Accounts that stand for more or less anyone using the PC.
const BROAD: [&str; 4] = ["S-1-1-0", "S-1-5-4", "S-1-5-11", "S-1-5-32-545"];

// The four general rights written out as the specific ones they stand for.
fn expanded(mask: u32) -> u32 {
    let mut full = mask;
    for (general, specific) in [
        (GENERIC_ALL, FULL),
        (GENERIC_READ, READ),
        (GENERIC_WRITE, WRITE),
        (GENERIC_EXECUTE, READ_RUN),
    ] {
        if mask & general != 0 {
            full |= specific;
        }
    }
    full & 0x001F_FFFF
}

pub fn level(mask: u32) -> &'static str {
    let mask = expanded(mask);
    let has = |wanted: u32| mask & wanted == wanted;
    if has(FULL) {
        "Full control"
    } else if has(MODIFY) {
        "Change and delete"
    } else if has(READ) && has(ADD_FILE) {
        "Read and write"
    } else if has(READ_RUN) {
        "Read and run"
    } else if has(READ) {
        "Read"
    } else if mask & (ADD_FILE | APPEND) != 0 {
        "Add or write only"
    } else {
        "Special rights"
    }
}

// The broad groups that could replace what is here. In a folder, adding a file is enough to plant
// one. Entries that only apply to what is inside do not count for the item itself.
pub fn broad_writers(access: &Access, folder: bool) -> Vec<String> {
    let Some(entries) = &access.entries else {
        return vec!["Everyone".to_string()];
    };
    let mut dangerous = ADD_FILE | DELETE | CHANGE_LIST | TAKE_OWNERSHIP;
    if folder {
        dangerous |= DELETE_INSIDE;
    }
    let rights = |sid: &str, allow: bool| {
        entries
            .iter()
            .filter(|e| e.sid == sid && e.allow == allow && e.flags & ONLY_INSIDE == 0)
            .fold(0, |all, e| all | expanded(e.mask))
    };
    BROAD
        .iter()
        .filter(|sid| rights(sid, true) & !rights(sid, false) & dangerous != 0)
        .filter_map(|sid| entries.iter().find(|e| e.sid == *sid))
        .map(|e| e.name.clone())
        .collect()
}

#[derive(Serialize, Debug, PartialEq)]
pub struct Line {
    pub name: String,
    pub allow: bool,
    pub level: &'static str,
    // Where the entry applies, such as "Only what is inside".
    pub applies: &'static str,
    pub inherited: bool,
    pub broad: bool,
}

fn line(entry: &Entry, folder: bool) -> Line {
    let inside = entry.flags & (PASSES_TO_FILES | PASSES_TO_FOLDERS) != 0;
    let applies = match (folder, entry.flags & ONLY_INSIDE != 0, inside) {
        (false, _, _) => "",
        (true, true, _) => "Only what is inside",
        (true, false, true) => "This folder and what is inside",
        (true, false, false) => "This folder only",
    };
    Line {
        name: entry.name.clone(),
        allow: entry.allow,
        level: level(entry.mask),
        applies,
        inherited: entry.flags & INHERITED != 0,
        broad: BROAD.contains(&entry.sid.as_str()),
    }
}

#[derive(Serialize)]
pub struct PermissionReport {
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub owner: String,
    pub lines: Vec<Line>,
    pub folder: bool,
}

pub fn report(access: &Access, folder: bool, steps: Vec<Step>) -> PermissionReport {
    let kind = if folder { "folder" } else { "file" };
    let writers = broad_writers(access, folder);
    let names: Vec<&str> = writers.iter().map(String::as_str).collect();
    let (status, headline, summary, action) = if access.entries.is_none() {
        (
            Status::Warning,
            "Anyone can do anything here".to_string(),
            "No access list".to_string(),
            Some(format!(
                "Right-click the {kind}, choose Properties, then Security, and add the people who \
                 should have access."
            )),
        )
    } else if writers.is_empty() {
        (
            Status::Info,
            format!("Broad groups cannot change this {kind}"),
            "No broad group can change it".to_string(),
            None,
        )
    } else {
        (
            Status::Warning,
            format!("Other users of this PC can change this {kind}"),
            format!("{} can change it", join_names(&names, "and")),
            Some(format!(
                "If that is not meant, right-click the {kind}, choose Properties, then Security, \
                 and remove their write permission."
            )),
        )
    };
    let finding = Finding {
        id: "access".to_string(),
        status,
        title: "Who can change it".to_string(),
        summary,
        checked: format!("I read the owner and access list of this {kind}. Nothing was changed."),
        why: "Anyone who can change a file can swap it for their own, and a program run by \
              someone else then runs theirs."
            .to_string(),
        action,
        details: vec![detail("Owner", access.owner.clone())],
        steps,
        urls: Vec::new(),
        note: Some(
            "This reads the list on this one item. What Windows finally allows can also depend on \
             the folders above it and on the groups an account belongs to."
                .to_string(),
        ),
    };
    PermissionReport {
        verdict: Verdict {
            status,
            headline,
            detail: String::new(),
        },
        findings: vec![finding],
        owner: access.owner.clone(),
        lines: access
            .entries
            .iter()
            .flatten()
            .map(|entry| line(entry, folder))
            .collect(),
        folder,
    }
}

// Called from the interface with invoke("check_permissions").
#[cfg(windows)]
#[tauri::command]
pub async fn check_permissions(path: String) -> Result<PermissionReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let started = std::time::Instant::now();
        let path = path.trim().trim_matches('"');
        let found = reader::local_path(path)?;
        let access = reader::access(&found)?;
        let step = Step::new(
            "Read the access list",
            "Asked Windows who owns this item and who is allowed to do what with it",
            "Win32 GetNamedSecurityInfoW (owner and DACL), LookupAccountSidW",
            format!("{} entries", access.entries.as_ref().map_or(0, Vec::len)),
            started,
        );
        Ok(report(&access, found.is_dir(), vec![step]))
    })
    .await
    .map_err(|_| "Tenax could not read the permissions.".to_string())?
}

#[cfg(not(windows))]
#[tauri::command]
pub async fn check_permissions(path: String) -> Result<PermissionReport, String> {
    let _ = path;
    Err("Permissions only runs on Windows.".to_string())
}

// The Windows folder picker. It returns nothing if the user closes it.
#[cfg(windows)]
#[tauri::command]
pub async fn choose_folder(window: tauri::WebviewWindow) -> Result<Option<String>, String> {
    let owner = window
        .hwnd()
        .map_err(|_| "Tenax could not open the folder picker.")?
        .0 as isize;
    tauri::async_runtime::spawn_blocking(move || {
        Ok(reader::choose(owner)?.map(|path| path.display().to_string()))
    })
    .await
    .map_err(|_| "Tenax could not open the folder picker.".to_string())?
}

#[cfg(not(windows))]
#[tauri::command]
pub async fn choose_folder() -> Result<Option<String>, String> {
    Err("Choosing a folder only runs on Windows.".to_string())
}

// =========================
// Tests
// =========================

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(sid: &str, allow: bool, mask: u32, flags: u8) -> Entry {
        Entry {
            sid: sid.to_string(),
            name: sid.to_string(),
            allow,
            mask,
            flags,
        }
    }

    fn list(entries: Vec<Entry>) -> Access {
        Access {
            owner: "owner".to_string(),
            entries: Some(entries),
        }
    }

    #[test]
    fn masks_read_as_words() {
        assert_eq!(level(FULL), "Full control");
        assert_eq!(level(GENERIC_ALL), "Full control");
        assert_eq!(level(MODIFY), "Change and delete");
        assert_eq!(level(READ_RUN), "Read and run");
        assert_eq!(level(GENERIC_READ | GENERIC_EXECUTE), "Read and run");
        assert_eq!(level(READ), "Read");
        assert_eq!(level(ADD_FILE), "Add or write only");
    }

    #[test]
    fn only_broad_groups_that_can_write_are_named() {
        let access = list(vec![
            entry("S-1-5-32-545", true, READ_RUN, 0),
            entry("S-1-5-32-544", true, FULL, 0),
            entry("S-1-1-0", true, MODIFY, 0),
        ]);
        assert_eq!(broad_writers(&access, true), ["S-1-1-0"]);
    }

    #[test]
    fn inside_only_and_denied_rights_do_not_count() {
        // As on the system drive: users may add to what is inside, not to the item itself.
        let inside = list(vec![entry("S-1-5-11", true, MODIFY, ONLY_INSIDE)]);
        assert!(broad_writers(&inside, true).is_empty());

        let denied = list(vec![
            entry("S-1-1-0", false, FULL, 0),
            entry("S-1-1-0", true, MODIFY, 0),
        ]);
        assert!(broad_writers(&denied, false).is_empty());
    }

    #[test]
    fn no_list_at_all_is_a_warning() {
        let open = Access {
            owner: "owner".to_string(),
            entries: None,
        };
        assert_eq!(
            report(&open, true, Vec::new()).verdict.status,
            Status::Warning
        );
    }

    #[test]
    fn a_folder_only_others_read_is_not_called_safe() {
        let report = report(
            &list(vec![entry("S-1-1-0", true, READ, 0)]),
            true,
            Vec::new(),
        );
        assert_eq!(report.verdict.status, Status::Info);
        assert!(report.lines[0].broad);
    }
}
