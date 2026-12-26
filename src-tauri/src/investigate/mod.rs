// Investigate: cases that keep a copy of each piece of evidence, its fingerprint and a history of
// what was done. Everything stays in the case folder the user chose, and nothing is sent.
//
// case.rs      the case folder and its database, with no interface code
// this file    the commands, the Windows pickers and the Recycle Bin

mod case;

use std::path::{Path, PathBuf};

use case::{Case, Origin, Verification};
use serde::Serialize;

use crate::finding::{Status, Verdict, count_of};

#[derive(Serialize)]
pub struct CaseView {
    #[serde(flatten)]
    pub case: Case,
    // Whether the folder is copied to OneDrive.
    pub synced: bool,
}

#[derive(Serialize)]
pub struct CaseCheck {
    pub view: CaseView,
    pub verdict: Verdict,
    pub result: Verification,
}

// Whether a folder sits inside one of this account's OneDrive folders.
fn in_one_drive(folder: &Path) -> bool {
    let lower = |path: &Path| path.to_string_lossy().to_lowercase();
    let folder = lower(folder);
    ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]
        .iter()
        .filter_map(std::env::var_os)
        .map(|root| lower(Path::new(&root)))
        .any(|root| {
            folder
                .strip_prefix(&root)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
        })
}

fn view(folder: &Path) -> Result<CaseView, String> {
    Ok(CaseView {
        synced: in_one_drive(folder),
        case: case::load(folder)?,
    })
}

fn verdict(result: &Verification) -> Verdict {
    let problems = result.problems();
    let files = result.checked.len();
    let (status, headline, detail) = if problems > 0 {
        (
            Status::Warning,
            format!("{} found", count_of(problems, "problem")),
            "Something in the case no longer matches its record.".to_string(),
        )
    } else {
        (
            Status::Ok,
            "Nothing has changed".to_string(),
            format!(
                "{} and the history match the record. Someone who can edit the whole case could \
                 rewrite it, so keep a copy of the latest fingerprint elsewhere.",
                count_of(files, "file")
            ),
        )
    };
    Verdict {
        status,
        headline,
        detail,
    }
}

// Sends a file or folder to the Recycle Bin. Windows asks first if it could only be deleted for good.
#[cfg(windows)]
fn recycle(path: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::UI::Shell::{
        FO_DELETE, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_SILENT, FOF_WANTNUKEWARNING,
        SHFILEOPSTRUCTW, SHFileOperationW,
    };
    use windows::core::PCWSTR;

    // Windows expects a list of paths, so it ends with two zeros.
    let from: Vec<u16> = path.as_os_str().encode_wide().chain([0, 0]).collect();
    let mut operation = SHFILEOPSTRUCTW {
        wFunc: FO_DELETE,
        pFrom: PCWSTR(from.as_ptr()),
        fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_WANTNUKEWARNING).0 as u16,
        ..Default::default()
    };
    // The path list lives until the call returns.
    let status = unsafe { SHFileOperationW(&mut operation) };
    if status != 0 || operation.fAnyOperationsAborted.as_bool() || path.exists() {
        return Err("Windows did not move it to the Recycle Bin.".to_string());
    }
    Ok(())
}

#[cfg(windows)]
fn local(text: &str) -> Result<PathBuf, String> {
    crate::permissions::reader::local_path(text)
}

// Runs file work away from the interface.
#[cfg(windows)]
async fn work<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(job)
        .await
        .map_err(|_| "Tenax could not finish that.".to_string())?
}

// Called from the interface before a case is made, to warn about synced folders.
#[tauri::command]
pub fn synced_folder(folder: String) -> bool {
    in_one_drive(Path::new(folder.trim()))
}

#[cfg(windows)]
#[tauri::command]
pub async fn create_case(parent: String, name: String) -> Result<CaseView, String> {
    work(move || view(&case::create(&local(parent.trim())?, &name)?)).await
}

#[cfg(windows)]
#[tauri::command]
pub async fn open_case(folder: String) -> Result<CaseView, String> {
    work(move || view(&local(folder.trim())?)).await
}

// Asks for a file and copies it into the case. Returns nothing if the picker is closed.
#[cfg(windows)]
#[tauri::command]
pub async fn add_evidence(
    window: tauri::WebviewWindow,
    folder: String,
    note: String,
    timezone: String,
) -> Result<Option<CaseView>, String> {
    let owner = window
        .hwnd()
        .map_err(|_| "Tenax could not open the file picker.")?
        .0 as isize;
    work(move || {
        let folder = local(&folder)?;
        let Some(from) = crate::file_check::windows::choose(owner)? else {
            return Ok(None);
        };
        let from = local(&from.display().to_string())?;
        let metadata = std::fs::metadata(&from).map_err(|_| "That file could not be read.")?;
        if crate::integrity::scan::online_only(&metadata) {
            return Err("That file is only online. Download it first.".to_string());
        }
        let origin = Origin {
            computer: std::env::var("COMPUTERNAME").unwrap_or_default(),
            windows: crate::windows_security::reader::windows_version().unwrap_or_default(),
            timezone,
            note,
        };
        case::add(&folder, &from, origin)?;
        view(&folder).map(Some)
    })
    .await
}

#[cfg(windows)]
#[tauri::command]
pub async fn verify_case(folder: String) -> Result<CaseCheck, String> {
    work(move || {
        let folder = local(&folder)?;
        let result = case::verify(&folder)?;
        Ok(CaseCheck {
            view: view(&folder)?,
            verdict: verdict(&result),
            result,
        })
    })
    .await
}

#[cfg(windows)]
#[tauri::command]
pub async fn remove_evidence(folder: String, id: i64) -> Result<CaseView, String> {
    work(move || {
        let folder = local(&folder)?;
        case::remove(&folder, id, recycle)?;
        view(&folder)
    })
    .await
}

// Sends the whole case folder to the Recycle Bin.
#[cfg(windows)]
#[tauri::command]
pub async fn delete_case(folder: String) -> Result<(), String> {
    work(move || {
        let folder = local(&folder)?;
        // Only a folder that really is a case can be deleted here.
        case::load(&folder)?;
        recycle(&folder)
    })
    .await
}

#[cfg(not(windows))]
mod unsupported {
    const MESSAGE: &str = "Investigate only runs on Windows.";

    #[tauri::command]
    pub async fn create_case() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn open_case() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn add_evidence() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn verify_case() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn remove_evidence() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn delete_case() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
}

#[cfg(not(windows))]
pub use unsupported::*;
