// Reads where a Windows shortcut points and what it passes on, without following it. The format is
// Microsoft's published shortcut (Shell Link) format. Every read is checked, as the file is not trusted.

use super::Inside;
use crate::finding::Status;
use crate::qr_scam::payload::clean;

// Programs that can do anything they are told to, so a shortcut to one is how a command is hidden.
const RUNNERS: &[&str] = &[
    "cmd.exe",
    "powershell",
    "pwsh",
    "mshta",
    "wscript",
    "cscript",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "curl.exe",
    "msiexec",
    "conhost",
];

const MAX_SHOWN: usize = 300;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    bytes
        .get(at..at + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<usize> {
    bytes
        .get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
}

#[derive(Default)]
struct Shortcut {
    target: String,
    arguments: String,
}

fn parse(bytes: &[u8]) -> Option<Shortcut> {
    let flags = u32_at(bytes, 0x14)?;
    let mut at = 0x4C;
    let mut found = Shortcut::default();
    if flags & 0x1 != 0 {
        at += 2 + usize::from(u16_at(bytes, at)?);
    }
    if flags & 0x2 != 0 {
        let size = u32_at(bytes, at)?;
        let info = bytes.get(at..at.checked_add(size)?)?;
        if u32_at(info, 8)? & 0x1 != 0 {
            let path = info.get(u32_at(info, 16)?..)?;
            let end = path.iter().position(|&byte| byte == 0)?;
            found.target = String::from_utf8_lossy(&path[..end]).into_owned();
        }
        at += size;
    }
    // Name, relative path, working folder and arguments follow, each only if its flag is set.
    for flag in [0x4, 0x8, 0x10, 0x20] {
        if flags & flag == 0 {
            continue;
        }
        let count = usize::from(u16_at(bytes, at)?);
        at += 2;
        let wide = flags & 0x80 != 0;
        let length = count * if wide { 2 } else { 1 };
        let raw = bytes.get(at..at + length)?;
        at += length;
        let text = if wide {
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes(*p))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            String::from_utf8_lossy(raw).into_owned()
        };
        if flag == 0x8 && found.target.is_empty() {
            found.target = text;
        } else if flag == 0x20 {
            found.arguments = text;
        }
    }
    Some(found)
}

fn shown(text: &str) -> String {
    let (text, _) = clean(text);
    let mut short: String = text.chars().take(MAX_SHOWN).collect();
    if short.len() < text.len() {
        short.push('…');
    }
    short
}

pub fn read(bytes: &[u8], inside: &mut Inside) {
    let Some(shortcut) = parse(bytes) else {
        inside.limit =
            Some("This shortcut is damaged, so where it points could not be read.".to_string());
        return;
    };
    let command = format!("{} {}", shortcut.target, shortcut.arguments).to_ascii_lowercase();
    if RUNNERS.iter().any(|runner| command.contains(runner)) {
        inside.add(
            Status::Risk,
            "Runs a command",
            "It starts a program that can do anything it is told",
        );
    } else if !shortcut.arguments.is_empty() {
        inside.add(
            Status::Warning,
            "Passes on instructions",
            "It starts a program with extra instructions",
        );
    }
    if shortcut.target.is_empty() {
        inside.limit = Some("Tenax could not read where this shortcut points.".to_string());
    } else {
        inside.add(Status::Info, "Opens", shown(&shortcut.target));
    }
    if !shortcut.arguments.is_empty() {
        inside.add(Status::Info, "With", shown(&shortcut.arguments));
        for word in crate::qr_scam::payload::links_in(&shortcut.arguments) {
            inside.link(word.trim_end_matches(['\'', '"', ')']));
        }
    }
}
