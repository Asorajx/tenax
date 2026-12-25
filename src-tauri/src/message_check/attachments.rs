// Lists the files attached to an email. Only the name, type and size are read: nothing in a file
// is opened, run or saved, so this cannot say what a file does.

use std::time::Instant;

use super::input::Attachment;
use crate::finding::{Finding, Status, Step, count_of, detail};

// Files that run on their own when opened.
const PROGRAMS: &[&str] = &[
    "exe", "msi", "msix", "appx", "scr", "com", "bat", "cmd", "ps1", "vbs", "vbe", "wsf", "hta",
    "js", "jse", "jar", "lnk", "apk",
];
// Files that are often used to carry a program or a fake sign-in page.
const CARRIERS: &[&str] = &[
    "html", "htm", "shtml", "svg", "iso", "img", "docm", "xlsm", "pptm", "one",
];
const ARCHIVES: &[&str] = &["zip", "rar", "7z", "gz", "cab"];
// Endings a disguised program often puts before its real one.
const DOCUMENTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt",
];

const MAX_ROWS: usize = 8;

// What one file's name and type say about it.
fn assess(file: &Attachment) -> (Status, &'static str) {
    let lower = file.name.trim_end_matches(['.', ' ']).to_lowercase();
    let mut endings = lower.rsplit('.');
    let last = endings.next().unwrap_or("");
    let before = endings.next().unwrap_or("").trim();
    let program = PROGRAMS.contains(&last);

    if file.disguised {
        (
            Status::Risk,
            "Its name hides characters that can disguise what it is",
        )
    } else if program && DOCUMENTS.contains(&before) {
        (Status::Risk, "A program named to look like a document")
    } else if program {
        (Status::Warning, "A program. Opening it runs it")
    } else if CARRIERS.contains(&last) {
        (
            Status::Warning,
            "This kind of file is often used to carry scams or harmful code",
        )
    } else if ARCHIVES.contains(&last) {
        (
            Status::Info,
            "A compressed file. What is inside was not checked",
        )
    } else {
        (Status::Info, "Not opened")
    }
}

fn size(bytes: usize) -> String {
    match bytes {
        0..1_000 => format!("{bytes} B"),
        1_000..1_000_000 => format!("{} KB", bytes.div_ceil(1_000)),
        _ => format!("{:.1} MB", bytes as f64 / 1_000_000.0),
    }
}

pub fn card(files: &[Attachment]) -> Option<Finding> {
    if files.is_empty() {
        return None;
    }
    let started = Instant::now();
    let mut judged: Vec<_> = files.iter().map(|file| (assess(file), file)).collect();
    judged.sort_by_key(|((status, _), _)| *status);
    let status = judged[0].0.0;

    let mut details: Vec<_> = judged
        .iter()
        .take(MAX_ROWS)
        .map(|((_, assessment), file)| {
            detail(&file.name, format!("{} · {}", file.kind, size(file.size))).because(*assessment)
        })
        .collect();
    if judged.len() > MAX_ROWS {
        details.push(detail("More", format!("{} more", judged.len() - MAX_ROWS)));
    }
    let worry = matches!(status, Status::Risk | Status::Warning);

    Some(Finding {
        id: "attachments".to_string(),
        status,
        title: "Attachments".to_string(),
        summary: count_of(files.len(), "file"),
        checked: "I read the name, type and size of each attached file.".to_string(),
        why: "Unexpected attachments can carry malware.".to_string(),
        action: worry.then(|| {
            "Do not open it. Check with the sender another way that they meant to send it."
                .to_string()
        }),
        details,
        steps: vec![Step::new(
            "Listed the attachments",
            "Read the name, type and size of each attached file, without opening any",
            "Read from the email's parts in memory. Nothing is written to disk",
            count_of(files.len(), "file"),
            started,
        )],
        note: Some("What is inside the files was not checked.".to_string()),
        urls: Vec::new(),
    })
}
