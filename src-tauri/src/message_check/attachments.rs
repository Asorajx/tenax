// Lists the files attached to an email. Only the name, type and size are read: nothing in a file
// is opened, run or saved, so this cannot say what a file does.

use std::time::Instant;

use super::input::Attachment;
use crate::file_check::names::{assess, size};
use crate::finding::{Finding, Status, Step, count_of, detail};

const MAX_ROWS: usize = 8;

pub fn card(files: &[Attachment]) -> Option<Finding> {
    if files.is_empty() {
        return None;
    }
    let started = Instant::now();
    let mut judged: Vec<_> = files
        .iter()
        .map(|file| (assess(&file.name, file.disguised), file))
        .collect();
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
