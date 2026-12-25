// What a file's name alone says about it, and how its size is shown.

use crate::finding::Status;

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
// Files that Windows can carry a signature on.
const SIGNED: &[&str] = &[
    "exe", "dll", "sys", "msi", "msix", "appx", "cab", "ocx", "scr", "ps1", "vbs", "js",
];

// The part after the last dot, in lower case. Windows ignores dots and spaces at the end.
pub fn ending(name: &str) -> String {
    let trimmed = name.trim_end_matches(['.', ' ']).to_lowercase();
    trimmed
        .rsplit_once('.')
        .map_or_else(String::new, |(_, ending)| ending.to_string())
}

pub fn is_program(name: &str) -> bool {
    PROGRAMS.contains(&ending(name).as_str())
}

pub fn signable(program: bool, ending: &str) -> bool {
    program || SIGNED.contains(&ending)
}

// What one file's name says about it. "disguised" means it held hidden or direction characters.
pub fn assess(name: &str, disguised: bool) -> (Status, &'static str) {
    let lower = name.trim_end_matches(['.', ' ']).to_lowercase();
    let mut endings = lower.rsplit('.');
    let last = endings.next().unwrap_or("");
    let before = endings.next().unwrap_or("").trim();
    let program = PROGRAMS.contains(&last);

    if disguised {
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
        (Status::Info, "A compressed file")
    } else {
        (Status::Info, "Not opened")
    }
}

pub fn size(bytes: usize) -> String {
    match bytes {
        0..1_000 => format!("{bytes} B"),
        1_000..1_000_000 => format!("{} KB", bytes.div_ceil(1_000)),
        _ => format!("{:.1} MB", bytes as f64 / 1_000_000.0),
    }
}
