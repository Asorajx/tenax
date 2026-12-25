// ZIP files and Office documents. Their list of contents is read, and a few small text parts are
// read in memory. Nothing is unpacked to disk.

use std::io::{Cursor, Read};

use zip::ZipArchive;

use super::{Inside, kind::Kind, names};
use crate::finding::Status;
use crate::qr_scam::payload::clean;

// The most of one part that is read, and the most entries looked at.
const MAX_PART: u64 = 2_000_000;
const MAX_ENTRIES: usize = 10_000;
// Unpacking to more than this, at more than this many times its size, is a trap for scanners.
const HUGE: u64 = 1_000_000_000;
const RATIO: u64 = 100;

pub fn read(bytes: &[u8], kind: Kind, ending: &str, inside: &mut Inside) {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        inside.limit =
            Some("This file is damaged, so its contents could not be listed.".to_string());
        return;
    };
    let document = matches!(kind, Kind::Word | Kind::Excel | Kind::PowerPoint);
    let (mut unpacked, mut locked, mut nested) = (0u64, 0, 0);
    let mut relations = Vec::new();

    for index in 0..archive.len().min(MAX_ENTRIES) {
        let Ok(entry) = archive.by_index_raw(index) else {
            continue;
        };
        unpacked = unpacked.saturating_add(entry.size());
        locked += usize::from(entry.encrypted());
        let Ok(path) = entry.name().map(|name| name.into_owned()) else {
            continue;
        };
        let lower = path.to_ascii_lowercase();
        if lower.ends_with("vbaproject.bin") {
            let honest = matches!(ending, "docm" | "xlsm" | "pptm" | "dotm" | "xltm" | "xlsb");
            inside.add(
                if honest {
                    Status::Warning
                } else {
                    Status::Risk
                },
                "Macros",
                if honest {
                    "This document carries code that can run"
                } else {
                    "Code hidden in a document whose name says it has none"
                },
            );
        } else if document && lower.ends_with(".rels") {
            relations.push(index);
        } else if !document && !entry.is_dir() {
            let file = path.rsplit('/').next().unwrap_or(&path);
            let (file, disguised) = clean(file);
            let (status, assessment) = names::assess(&file, disguised);
            if matches!(status, Status::Risk | Status::Warning)
                && (names::is_program(&file) || disguised || status == Status::Risk)
            {
                inside.add(status, file, assessment);
            } else if matches!(
                names::ending(&file).as_str(),
                "zip" | "rar" | "7z" | "iso" | "img"
            ) {
                nested += 1;
            }
        }
    }

    for index in relations {
        let Ok(entry) = archive.by_index(index) else {
            continue;
        };
        let mut text = String::new();
        if entry.take(MAX_PART).read_to_string(&mut text).is_ok() {
            external(&text, inside);
        }
    }

    if locked > 0 {
        inside.add(
            Status::Warning,
            "Password protected",
            format!("{locked} inside cannot be checked, by Tenax or by many scanners"),
        );
        inside.limit = Some("Locked files inside could not be read.".to_string());
    }
    if nested > 0 {
        inside.add(
            Status::Info,
            "Archives inside",
            format!("{nested} not looked into"),
        );
    }
    if unpacked > HUGE && unpacked / (bytes.len() as u64).max(1) > RATIO {
        inside.add(
            Status::Warning,
            "Unpacks to a huge size",
            names::size(unpacked as usize),
        );
    }
    if !document {
        inside.add(Status::Info, "Files inside", archive.len().to_string());
    }
    if archive.len() > MAX_ENTRIES {
        inside.limit = Some("Only the first 10,000 files inside were looked at.".to_string());
    }
}

// Things a document fetches or links to from outside itself.
fn external(relations: &str, inside: &mut Inside) {
    for tag in relations.split("<Relationship ").skip(1) {
        let tag = tag.split('>').next().unwrap_or("");
        let value = |name: &str| {
            tag.split_once(&format!("{name}=\""))
                .and_then(|(_, rest)| rest.split_once('"'))
                .map(|(value, _)| value.replace("&amp;", "&"))
        };
        if value("TargetMode").as_deref() != Some("External") {
            continue;
        }
        let Some(target) = value("Target") else {
            continue;
        };
        let kind = value("Type").unwrap_or_default();
        let shown = super::hidden_secrets(&target);
        if kind.ends_with("/hyperlink") {
            inside.link(&target);
        } else if kind.ends_with("/attachedTemplate")
            || kind.ends_with("/oleObject")
            || kind.ends_with("/frame")
        {
            inside.add(
                Status::Risk,
                "Loads content from outside when opened",
                shown,
            );
            inside.link(&target);
        } else {
            inside.add(Status::Warning, "Fetches something from outside", shown);
            inside.link(&target);
        }
    }
}

// The older Office format is not unpacked. Only the sign of macros is looked for.
pub fn old_office(bytes: &[u8], inside: &mut Inside) {
    let wide: Vec<u8> = "_VBA_PROJECT".bytes().flat_map(|byte| [byte, 0]).collect();
    if bytes.windows(wide.len()).any(|window| window == wide) {
        inside.add(
            Status::Warning,
            "Macros",
            "This file carries code that can run",
        );
    }
    inside.limit = Some("This older format is only checked for macros.".to_string());
}
