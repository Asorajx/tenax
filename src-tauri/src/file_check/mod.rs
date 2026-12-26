// File Checker: says what a file really is and points out what is risky inside it. It runs entirely
// on this PC. A file is only read: nothing in it is opened, run, unpacked to disk, saved or logged.
// It is not an antivirus, so it never says that a file is safe.
//
// names.rs     what a file's name says, shared with the Message Checker's attachments
// kind.rs      what the file really is, from its first bytes
// archive.rs   ZIP files and Office documents, read without unpacking them to disk
// shortcut.rs  where a Windows shortcut points and what it would run
// pdf.rs       actions, scripts and links inside a PDF
// script.rs    scripts and web pages
// windows.rs   the signature, the download source and the file picker

mod archive;
mod kind;
pub(crate) mod names;
mod pdf;
mod script;
mod shortcut;
#[cfg(windows)]
pub(crate) mod windows;

#[cfg(test)]
mod tests;

use std::io::Read;
use std::path::Path;
use std::time::Instant;

use serde::Serialize;
use sha2::{Digest, Sha256};
use tauri::ipc::{InvokeBody, Request};

use crate::finding::{Detail, Finding, Status, Step, Verdict, count_of, detail};
use crate::qr_scam::payload::{clean, mask_address, percent_decode};
use crate::url_check::{Link, linked};
use kind::Kind;

// Larger files are refused, so that checking one cannot use up the PC's memory.
const MAX_BYTES: u64 = 100_000_000;

// The most links shown with their own breakdown.
const MAX_LINKS: usize = 10;

// The most lines a card lists before the rest are counted.
const MAX_ROWS: usize = 8;

#[derive(Serialize)]
pub struct FileReport {
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub name: String,
    // What the file really is, in a few words.
    pub kind: &'static str,
    pub size: String,
    pub sha256: String,
    pub links: Vec<Link>,
    pub unlisted: usize,
    // How long the check took, not counting the time spent in the file picker.
    pub seconds: f64,
    // Another tool that can look further into this file: "qr" or "message".
    pub opens: Option<&'static str>,
    // The file itself, so it can be handed to that tool. Only filled in for a chosen file, as the
    // interface already has a dropped one.
    pub contents: Option<Vec<u8>>,
}

// What was found inside a file, before it becomes a card.
#[derive(Default)]
pub(crate) struct Inside {
    pub rows: Vec<(Status, String, String)>,
    pub links: Vec<String>,
    // Why part of the file could not be read, if it could not.
    pub limit: Option<String>,
}

impl Inside {
    pub fn add(&mut self, status: Status, label: impl Into<String>, value: impl Into<String>) {
        self.rows.push((status, label.into(), value.into()));
    }

    pub fn link(&mut self, url: &str) {
        let web = url.to_ascii_lowercase();
        if (web.starts_with("http://") || web.starts_with("https://"))
            && !self.links.iter().any(|known| known == url)
        {
            self.links.push(url.to_string());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn card(
    id: &str,
    title: &str,
    status: Status,
    summary: impl Into<String>,
    why: &str,
    action: Option<&str>,
    details: Vec<Detail>,
    note: Option<String>,
    step: Step,
) -> Finding {
    Finding {
        id: id.to_string(),
        status,
        title: title.to_string(),
        summary: summary.into(),
        checked: step.plain.clone(),
        why: why.to_string(),
        action: action.map(str::to_string),
        details,
        steps: vec![step],
        note,
        urls: Vec::new(),
    }
}

// The percent encoded name sent with a dropped file.
fn name_from(header: Option<&str>) -> String {
    let name = percent_decode(header.unwrap_or(""));
    if name.is_empty() {
        "Unnamed file".to_string()
    } else {
        name
    }
}

// Called from the interface with invoke("check_file", bytes) for a dropped or pasted file. Its
// location on the PC is not known, so its signature and download source are not checked.
#[tauri::command]
pub async fn check_file(request: Request<'_>) -> Result<FileReport, String> {
    let InvokeBody::Raw(bytes) = request.body() else {
        return Err("Tenax could not read this file.".to_string());
    };
    let name = name_from(
        request
            .headers()
            .get("x-file-name")
            .and_then(|value| value.to_str().ok()),
    );
    let bytes = bytes.clone();
    // A large file takes a moment, so it is checked away from the window's own thread.
    tauri::async_runtime::spawn_blocking(move || guarded(&name, &bytes, None))
        .await
        .map_err(|_| "Tenax could not check this file.".to_string())?
}

// Called from the interface with invoke("choose_file"). Shows the Windows file picker and checks
// the chosen file, including what only its location can tell. Nothing chosen gives no report.
#[cfg(windows)]
#[tauri::command]
pub async fn choose_file(window: tauri::WebviewWindow) -> Result<Option<FileReport>, String> {
    let owner = window
        .hwnd()
        .map_err(|_| "Tenax could not open the file picker.")?
        .0 as isize;
    tauri::async_runtime::spawn_blocking(move || {
        let Some(path) = windows::choose(owner)? else {
            return Ok(None);
        };
        check_path(&path).map(Some)
    })
    .await
    .map_err(|_| "Tenax could not check this file.".to_string())?
}

// Called from the interface with invoke("check_file_at") for a file another tool points to.
#[cfg(windows)]
#[tauri::command]
pub async fn check_file_at(path: String) -> Result<FileReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let path = crate::permissions::reader::local_path(&path)?;
        let metadata = std::fs::metadata(&path).map_err(|_| "Tenax could not read this file.")?;
        if crate::integrity::scan::online_only(&metadata) {
            return Err("That file is only online. Download it first.".to_string());
        }
        check_path(&path)
    })
    .await
    .map_err(|_| "Tenax could not check this file.".to_string())?
}

#[cfg(not(windows))]
#[tauri::command]
pub async fn check_file_at(path: String) -> Result<FileReport, String> {
    let _ = path;
    Err("Checking a file by its location only runs on Windows.".to_string())
}

#[cfg(not(windows))]
#[tauri::command]
pub async fn choose_file() -> Result<Option<FileReport>, String> {
    Err("Choosing a file only runs on Windows.".to_string())
}

#[cfg(windows)]
fn check_path(path: &Path) -> Result<FileReport, String> {
    let unreadable = |_| "Tenax could not read this file.".to_string();
    let file = std::fs::File::open(path).map_err(unreadable)?;
    if file.metadata().map_err(unreadable)?.len() > MAX_BYTES {
        return Err("That file is too large to check. The most is 100 MB.".to_string());
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    let name = path.file_name().map_or_else(
        || "Unnamed file".to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    let mut report = guarded(&name, &bytes, Some(path))?;
    if report.opens.is_some() {
        report.contents = Some(bytes);
    }
    Ok(report)
}

// The largest picture or email the other tools read.
const MAX_HANDOFF: usize = 10_000_000;

fn opens(kind: Kind, ending: &str, length: usize) -> Option<&'static str> {
    if length > MAX_HANDOFF {
        None
    } else if matches!(kind, Kind::Png | Kind::Jpeg) {
        Some("qr")
    } else {
        (ending == "eml" && matches!(kind, Kind::Text | Kind::Web)).then_some("message")
    }
}

// The message of a panic can repeat what was being read, so a failure becomes a plain error.
fn guarded(name: &str, bytes: &[u8], path: Option<&Path>) -> Result<FileReport, String> {
    std::panic::catch_unwind(|| analyse(name, bytes, path))
        .unwrap_or_else(|_| Err("Tenax could not read this file.".to_string()))
}

fn analyse(name: &str, bytes: &[u8], path: Option<&Path>) -> Result<FileReport, String> {
    if bytes.len() as u64 > MAX_BYTES {
        return Err("That file is too large to check. The most is 100 MB.".to_string());
    }
    if bytes.is_empty() {
        return Err("That file is empty.".to_string());
    }
    let started = Instant::now();
    let (name, disguised) = clean(name);
    let kind = kind::of(bytes);
    let ending = names::ending(&name);
    let sha256: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    let mut findings = vec![
        type_card(kind, &ending, started),
        name_card(&name, disguised),
    ];

    let inside_started = Instant::now();
    let mut inside = Inside::default();
    match kind {
        Kind::Zip | Kind::Word | Kind::Excel | Kind::PowerPoint | Kind::Java | Kind::Android => {
            archive::read(bytes, kind, &ending, &mut inside)
        }
        Kind::OldOffice => archive::old_office(bytes, &mut inside),
        Kind::Shortcut => shortcut::read(bytes, &mut inside),
        Kind::Pdf => pdf::read(bytes, &mut inside),
        Kind::Web | Kind::Svg => script::read(bytes, true, &mut inside),
        Kind::Text if script::is_script(&ending) => script::read(bytes, false, &mut inside),
        Kind::Rar | Kind::SevenZip | Kind::Gzip | Kind::Cabinet | Kind::DiskImage => {
            inside.limit = Some("Tenax cannot list what is inside this kind of file.".to_string());
        }
        _ => {}
    }

    // A saved email needs the Message Checker, so finding nothing here is not a clean result.
    if opens(kind, &ending, bytes.len()) == Some("message") {
        inside.limit = Some(
            "Use Check message to check what this email says and what is attached.".to_string(),
        );
    }

    #[cfg(windows)]
    {
        if names::signable(kind == Kind::Program, &ending) {
            findings.push(windows::signature_card(path));
        }
        if let Some(path) = path {
            findings.push(windows::origin_card(path, &mut inside));
        }
    }
    #[cfg(not(windows))]
    let _ = path;

    if let Some(finding) = inside_card(&inside, kind, &ending, inside_started) {
        findings.push(finding);
    }

    // A program with a good signature is expected to be a program, so that alone is not a warning.
    let signed = findings
        .iter()
        .any(|finding| finding.id == "signature" && finding.status == Status::Ok);
    if signed {
        for finding in findings.iter_mut().filter(|finding| finding.id == "name") {
            if finding.status == Status::Warning {
                finding.status = Status::Info;
                finding.action = None;
            }
        }
    }

    let unlisted = inside.links.len().saturating_sub(MAX_LINKS);
    let mut link_cards = Vec::new();
    let links: Vec<Link> = inside
        .links
        .iter()
        .take(MAX_LINKS)
        .enumerate()
        .map(|(index, url)| linked(url, index + 1, &mut link_cards))
        .collect();
    if !links.is_empty() {
        findings.push(links_card(&links, inside.links.len()));
    }

    // The most serious card comes first.
    findings.sort_by_key(|finding| finding.status);
    let verdict = verdict(&findings);
    findings.extend(link_cards);
    Ok(FileReport {
        verdict,
        findings,
        name,
        kind: kind.label(),
        size: names::size(bytes.len()),
        sha256,
        links,
        unlisted,
        seconds: started.elapsed().as_secs_f64(),
        opens: opens(kind, &ending, bytes.len()),
        contents: None,
    })
}

fn type_card(kind: Kind, ending: &str, started: Instant) -> Finding {
    let expected = kind::expected(ending);
    let matches = kind.fits(ending);
    let runs = matches!(kind, Kind::Program | Kind::Shortcut | Kind::OtherProgram);
    let (status, summary) = match (matches, expected) {
        (true, _) => (Status::Info, format!("{} · matches its name", kind.label())),
        (false, _) if runs => (
            Status::Risk,
            format!(
                "Really a {}",
                kind.label().replacen("Program", "program", 1)
            ),
        ),
        (false, Some(_)) => (
            Status::Warning,
            format!("Not what its name says: {}", kind.label()),
        ),
        (false, None) => (Status::Info, kind.label().to_string()),
    };
    let mut details = vec![detail("Really is", kind.label())];
    if !ending.is_empty() {
        details.push(detail("Named as", format!(".{ending}")));
    }
    card(
        "type",
        "File type",
        status,
        summary,
        "A file can be given any name. What it contains decides what happens when it is opened.",
        matches!(status, Status::Risk | Status::Warning).then_some(
            "Do not open it. A file that pretends to be something else is rarely innocent.",
        ),
        details,
        None,
        Step::new(
            "Read the start of the file",
            "Compared what the file contains with what its name says",
            "Recognised the file from its first bytes and its parts",
            kind.label().to_string(),
            started,
        ),
    )
}

fn name_card(name: &str, disguised: bool) -> Finding {
    let started = Instant::now();
    let (status, assessment) = names::assess(name, disguised);
    let worry = matches!(status, Status::Risk | Status::Warning);
    let summary = if worry {
        assessment.to_string()
    } else {
        "Checked · no suspicious patterns".to_string()
    };
    card(
        "name",
        "File name",
        status,
        summary,
        "Names are chosen to make a file look harmless.",
        worry.then_some("Check with the sender another way that they meant to send it."),
        vec![detail("Name", name)],
        None,
        Step::new(
            "Checked the name",
            "Looked for a disguised ending, hidden characters and kinds of file that run",
            "Read the name only",
            if worry {
                "Something to look at"
            } else {
                "Nothing unusual"
            }
            .to_string(),
            started,
        ),
    )
}

// What was found inside, with the most serious first.
fn inside_card(inside: &Inside, kind: Kind, ending: &str, started: Instant) -> Option<Finding> {
    let looked = matches!(
        kind,
        Kind::Zip
            | Kind::Word
            | Kind::Excel
            | Kind::PowerPoint
            | Kind::Java
            | Kind::Android
            | Kind::OldOffice
            | Kind::Shortcut
            | Kind::Pdf
            | Kind::Web
            | Kind::Svg
    ) || (kind == Kind::Text && script::is_script(ending));
    if !looked && inside.rows.is_empty() && inside.limit.is_none() {
        return None;
    }
    let mut rows = inside.rows.clone();
    rows.sort_by_key(|row| row.0);
    let worst = rows.first().map(|row| row.0);
    let status = match worst {
        Some(worst @ (Status::Risk | Status::Warning)) => worst,
        _ if inside.limit.is_some() => Status::Limited,
        _ => Status::Info,
    };
    let concerns = rows
        .iter()
        .filter(|row| matches!(row.0, Status::Risk | Status::Warning))
        .count();
    let summary = match status {
        Status::Risk | Status::Warning => count_of(concerns, "sign"),
        Status::Limited => "Limited analysis".to_string(),
        _ => "Checked · no suspicious patterns".to_string(),
    };
    let mut details: Vec<Detail> = rows
        .iter()
        .take(MAX_ROWS)
        .map(|(_, label, value)| detail(label, value.clone()))
        .collect();
    if rows.len() > MAX_ROWS {
        details.push(detail("More", format!("{} more", rows.len() - MAX_ROWS)));
    }
    Some(card(
        "inside",
        "Inside the file",
        status,
        summary,
        "Files can carry programs, scripts and links that act when they are opened.",
        matches!(status, Status::Risk | Status::Warning).then_some(
            "Do not open it unless you expected it and have checked with the sender another way.",
        ),
        details,
        inside.limit.clone(),
        Step::new(
            "Looked inside the file",
            "Looked for programs, scripts, macros, automatic actions and links",
            "Read the contents in memory. Nothing is run or unpacked to disk",
            count_of(rows.len(), "thing") + " noted",
            started,
        ),
    ))
}

// One card for all the links, so that a bad link counts towards the result.
fn links_card(links: &[Link], found: usize) -> Finding {
    let started = Instant::now();
    let status = match links.iter().map(|link| link.status).min() {
        Some(worst @ (Status::Risk | Status::Warning)) => worst,
        _ => Status::Info,
    };
    let concerns = links
        .iter()
        .filter(|link| matches!(link.status, Status::Risk | Status::Warning))
        .count();
    let summary = if concerns > 0 {
        format!("{} of {} need a look", concerns, count_of(found, "link"))
    } else {
        format!("{} · no suspicious patterns", count_of(found, "link"))
    };
    card(
        "links",
        "Links",
        status,
        summary,
        "A file can lead you to a scam website.",
        (concerns > 0).then_some("Do not open these links."),
        Vec::new(),
        None,
        Step::new(
            "Checked the links",
            "Looked at where each link goes, without opening any of them",
            "The same checks as the URL Checker",
            count_of(found, "link"),
            started,
        ),
    )
}

fn verdict(findings: &[Finding]) -> Verdict {
    let worst = |status: Status| findings.iter().any(|finding| finding.status == status);
    let (status, headline, detail) = if worst(Status::Risk) {
        (
            Status::Risk,
            "Strong warning signs in this file.",
            "Do not open it until you have checked where it came from.",
        )
    } else if worst(Status::Warning) {
        (
            Status::Warning,
            "Some things worth checking.",
            "Read the warning signs before opening this file.",
        )
    } else if worst(Status::Limited) {
        (
            Status::Limited,
            "Only part of this file could be checked.",
            "What was checked showed no warning signs, so this is not a clean result.",
        )
    } else {
        (
            Status::Info,
            "No warning signs found.",
            "This is not an antivirus scan. Finding nothing does not mean the file is harmless.",
        )
    };
    Verdict {
        status,
        headline: headline.to_string(),
        detail: detail.to_string(),
    }
}

// A web address that may carry a password or token, with those parts hidden.
pub(crate) fn hidden_secrets(address: &str) -> String {
    mask_address(address).0
}
