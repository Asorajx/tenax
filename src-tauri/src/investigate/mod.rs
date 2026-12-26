// Investigate: cases that keep a copy of each piece of evidence, its fingerprint and a history of
// what was done. Everything stays in the case folder the user chose, and nothing is sent.
//
// case.rs      the case folder and its database, with no interface code
// detect.rs    the detection rules
// email.rs     reads a saved email
// entry.rs     writes emails and tool results in the shape of a log entry
// event.rs     reads the XML of one event and hides likely passwords
// log.rs       exports and reads Windows event logs
// report.rs    writes the report
// this file    the commands, the Windows pickers and the Recycle Bin

mod case;
mod detect;
mod email;
mod entry;
mod event;
#[cfg(windows)]
mod log;
mod report;

use std::path::{Path, PathBuf};

use case::{Alerts, Case, Filter, Origin, Page, Verification};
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

#[derive(Serialize)]
pub struct Collected {
    pub view: CaseView,
    // The logs that could not be collected, and why.
    pub problems: Vec<String>,
}

#[derive(Serialize)]
pub struct Field {
    pub name: String,
    pub value: String,
}

#[derive(Serialize)]
pub struct EventDetail {
    pub fields: Vec<Field>,
    // Whether any value was hidden.
    pub hidden: bool,
}

fn detail(raw: &str, reveal: bool) -> EventDetail {
    let mut hidden = false;
    let fields = event::parse(raw)
        .map(|found| found.fields)
        .unwrap_or_default()
        .into_iter()
        .map(|(name, value)| {
            let value = if reveal {
                value
            } else {
                let shown = event::shown(&name, &value);
                hidden |= shown != value;
                shown
            };
            Field { name, value }
        })
        .collect();
    EventDetail { fields, hidden }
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

// Whether a file is one Tenax can read events from.
#[cfg(windows)]
fn has_extension(path: &Path, wanted: &str) -> bool {
    path.extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case(wanted))
}

#[cfg(windows)]
fn read(path: &Path, each: &mut dyn FnMut(&str) -> bool) -> Option<String> {
    if has_extension(path, "eml") {
        email::read(path, each)
    } else if has_extension(path, "tenax") {
        entry::read(path, each)
    } else {
        log::read(path, each)
    }
}

// Where evidence is being added from.
#[cfg(windows)]
fn origin(timezone: String, note: String) -> Origin {
    Origin {
        computer: std::env::var("COMPUTERNAME").unwrap_or_default(),
        windows: crate::windows_security::reader::windows_version().unwrap_or_default(),
        timezone,
        note,
    }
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
        let readable = has_extension(&from, "evtx") || has_extension(&from, "eml");
        let id = case::add(&folder, &from, origin(timezone, note))?;
        if readable {
            case::read_events(&folder, id, read)?;
        }
        view(&folder).map(Some)
    })
    .await
}

// Writes something another tool holds into the case and reads it, as one piece of evidence.
#[cfg(windows)]
fn keep(
    folder: &Path,
    name: &str,
    source: &str,
    timezone: String,
    bytes: &[u8],
) -> Result<CaseView, String> {
    let original = format!("Added from {source}");
    let origin = origin(timezone, String::new());
    let id = case::collect(folder, name, &original, origin, |to| {
        std::fs::write(to, bytes).map_err(|error| format!("It could not be saved. {error}"))
    })?;
    case::read_events(folder, id, read)?;
    view(folder)
}

// Adds what a tool showed to the case.
#[cfg(windows)]
#[tauri::command]
pub async fn add_to_case(
    folder: String,
    source: String,
    title: String,
    fields: Vec<(String, String)>,
    timezone: String,
) -> Result<CaseView, String> {
    work(move || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |time| time.as_millis() as i64);
        let entry = entry::result(&source, &title, fields, now)?;
        let name = format!("{source}.tenax");
        keep(&local(&folder)?, &name, &source, timezone, entry.as_bytes())
    })
    .await
}

// Adds the email that Message Checker was given, exactly as it was.
#[cfg(windows)]
#[tauri::command]
pub async fn add_email(
    folder: String,
    bytes: Vec<u8>,
    timezone: String,
) -> Result<CaseView, String> {
    work(move || {
        let folder = local(&folder)?;
        keep(&folder, "Email.eml", "Message Checker", timezone, &bytes)
    })
    .await
}

// Exports the chosen logs of this PC into the case and reads them.
#[cfg(windows)]
#[tauri::command]
pub async fn collect_logs(
    folder: String,
    logs: Vec<String>,
    timezone: String,
) -> Result<Collected, String> {
    work(move || {
        let folder = local(&folder)?;
        let mut problems = Vec::new();
        for id in &logs {
            let source = log::source(id)?;
            let original = format!("Windows log on this PC: {}", source.channel);
            let collected = case::collect(
                &folder,
                source.file,
                &original,
                origin(timezone.clone(), String::new()),
                |to| log::export(source.channel, to),
            )
            .and_then(|id| case::read_events(&folder, id, log::read));
            if let Err(error) = collected {
                problems.push(error);
            }
        }
        Ok(Collected {
            view: view(&folder)?,
            problems,
        })
    })
    .await
}

// Reads a log that was added but not read, such as after Tenax was stopped part way.
#[cfg(windows)]
#[tauri::command]
pub async fn read_events(folder: String, id: i64) -> Result<CaseView, String> {
    work(move || {
        let folder = local(&folder)?;
        case::read_events(&folder, id, read)?;
        view(&folder)
    })
    .await
}

// A page of the case's events that match the filter.
#[cfg(windows)]
#[tauri::command]
pub async fn search_events(folder: String, filter: Filter, offset: usize) -> Result<Page, String> {
    work(move || {
        let mut page = case::search(&local(&folder)?, &filter, offset)?;
        for row in &mut page.rows {
            row.summary = event::hide(&row.summary);
        }
        Ok(page)
    })
    .await
}

// What the rules make of the case.
#[cfg(windows)]
#[tauri::command]
pub async fn find_alerts(folder: String) -> Result<Alerts, String> {
    work(move || {
        let mut found = case::alerts(&local(&folder)?)?;
        for alert in &mut found.alerts {
            alert.summary = event::hide(&alert.summary);
        }
        Ok(found)
    })
    .await
}

// Each of these changes the case, and returns it so the history shown is current.
#[cfg(windows)]
async fn changed(
    folder: String,
    job: impl FnOnce(&Path) -> Result<(), String> + Send + 'static,
) -> Result<CaseView, String> {
    work(move || {
        let folder = local(&folder)?;
        job(&folder)?;
        view(&folder)
    })
    .await
}

#[cfg(windows)]
#[tauri::command]
pub async fn decide_alert(
    folder: String,
    key: String,
    about: String,
    status: String,
    reason: String,
) -> Result<CaseView, String> {
    changed(folder, move |folder| {
        case::decide(folder, &key, &about, &status, &reason)
    })
    .await
}

#[cfg(windows)]
#[tauri::command]
pub async fn add_indicator(
    folder: String,
    kind: String,
    value: String,
) -> Result<CaseView, String> {
    changed(folder, move |folder| {
        case::add_indicator(folder, &kind, &value)
    })
    .await
}

#[cfg(windows)]
#[tauri::command]
pub async fn remove_indicator(folder: String, id: i64) -> Result<CaseView, String> {
    changed(folder, move |folder| case::remove_indicator(folder, id)).await
}

#[cfg(windows)]
#[tauri::command]
pub async fn set_thresholds(
    folder: String,
    failures: u32,
    minutes: u32,
) -> Result<CaseView, String> {
    changed(folder, move |folder| {
        case::set_thresholds(folder, failures, minutes)
    })
    .await
}

#[cfg(windows)]
#[tauri::command]
pub async fn write_case(
    folder: String,
    notes: String,
    conclusion: String,
) -> Result<CaseView, String> {
    changed(folder, move |folder| {
        case::write_texts(folder, &notes, &conclusion)
    })
    .await
}

// Marks an event for the report, or unmarks it when no note is given.
#[cfg(windows)]
#[tauri::command]
pub async fn mark_event(folder: String, id: i64, note: Option<String>) -> Result<CaseView, String> {
    changed(folder, move |folder| {
        case::mark(folder, id, note.as_deref())
    })
    .await
}

#[derive(Serialize)]
pub struct SavedReport {
    pub view: CaseView,
    pub path: String,
}

#[cfg(windows)]
#[tauri::command]
pub async fn save_report(folder: String) -> Result<SavedReport, String> {
    work(move || {
        let folder = local(&folder)?;
        let path = case::save_report(&folder)?;
        Ok(SavedReport {
            view: view(&folder)?,
            path: path.display().to_string(),
        })
    })
    .await
}

// The fields of one event. Likely passwords stay hidden unless the user asks to see them.
#[cfg(windows)]
#[tauri::command]
pub async fn show_event(folder: String, id: i64, reveal: bool) -> Result<EventDetail, String> {
    work(move || Ok(detail(&case::raw_event(&local(&folder)?, id)?, reveal))).await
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
    #[tauri::command]
    pub async fn collect_logs() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn read_events() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn search_events() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn show_event() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn find_alerts() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn decide_alert() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn add_indicator() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn remove_indicator() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn set_thresholds() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn write_case() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn mark_event() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn save_report() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn add_to_case() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
    #[tauri::command]
    pub async fn add_email() -> Result<(), String> {
        Err(MESSAGE.to_string())
    }
}

#[cfg(not(windows))]
pub use unsupported::*;
