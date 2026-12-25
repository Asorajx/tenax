// Looks for actions, scripts, attached files and links in a PDF. It searches the file and its
// compressed parts for the names a PDF uses for these. It is not a full PDF reader, so it can miss
// things that are hidden with care.

use std::io::Read;

use flate2::read::ZlibDecoder;

use super::Inside;
use crate::finding::Status;

// The most read from one compressed part, and from all of them together.
const MAX_PART: u64 = 5_000_000;
const MAX_TOTAL: usize = 40_000_000;

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|at| at + from)
}

// The compressed parts, unpacked in memory. Returns false if any of them could not be.
fn unpack(bytes: &[u8], out: &mut Vec<u8>) -> bool {
    let mut at = 0;
    let mut all = true;
    while let Some(start) = find(bytes, b"stream", at) {
        let Some(end) = find(bytes, b"endstream", start + 6) else {
            break;
        };
        at = end + 9;
        // The words just before the stream say how it is packed.
        let before = &bytes[start.saturating_sub(300)..start];
        if find(before, b"FlateDecode", 0).is_none() {
            continue;
        }
        let mut data = &bytes[start + 6..end];
        data = data.strip_prefix(b"\r").unwrap_or(data);
        data = data.strip_prefix(b"\n").unwrap_or(data);
        let mut part = Vec::new();
        let read = ZlibDecoder::new(data).take(MAX_PART).read_to_end(&mut part);
        all &= read.is_ok() || !part.is_empty();
        out.push(b'\n');
        out.extend(part);
        if out.len() > MAX_TOTAL {
            return false;
        }
    }
    all
}

// A PDF may write any letter of a name as #xx, to hide it from a simple search.
fn unescape_names(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = bytes
            .get(at + 1..at + 3)
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match (bytes[at], hex) {
            (b'#', Some(byte)) if byte.is_ascii_alphabetic() => {
                out.push(byte);
                at += 3;
            }
            (byte, _) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    out
}

// Whether a name such as "/JS" is used, and not just the start of a longer one.
fn uses(bytes: &[u8], name: &str) -> bool {
    let mut at = 0;
    while let Some(found) = find(bytes, name.as_bytes(), at) {
        at = found + name.len();
        if !bytes.get(at).is_some_and(u8::is_ascii_alphanumeric) {
            return true;
        }
    }
    false
}

// The web addresses of link actions, written as /URI (https://...).
fn links(bytes: &[u8], inside: &mut Inside) {
    let mut at = 0;
    while let Some(found) = find(bytes, b"/URI", at) {
        at = found + 4;
        let rest = &bytes[at..(at + 2100).min(bytes.len())];
        let rest = rest.trim_ascii_start();
        let Some(text) = rest.strip_prefix(b"(") else {
            continue;
        };
        if let Some(end) = text.iter().position(|&byte| byte == b')') {
            inside.link(&String::from_utf8_lossy(&text[..end]).replace('\\', ""));
        }
    }
}

pub fn read(bytes: &[u8], inside: &mut Inside) {
    let mut unpacked = Vec::new();
    let all = unpack(bytes, &mut unpacked);
    let mut text = bytes.to_vec();
    text.extend(unpacked);
    let text = unescape_names(&text);

    let script = uses(&text, "/JavaScript") || uses(&text, "/JS");
    let automatic = uses(&text, "/OpenAction") || uses(&text, "/AA");
    if uses(&text, "/Launch") {
        inside.add(
            Status::Risk,
            "Starts a program",
            "It asks the reader to run something outside the document",
        );
    }
    if script && automatic {
        inside.add(
            Status::Warning,
            "Script that runs on opening",
            "Ordinary documents rarely need this",
        );
    } else if script {
        inside.add(Status::Warning, "Script", "The document carries code");
    } else if automatic {
        inside.add(
            Status::Info,
            "Does something on opening",
            "Often only the page it opens at",
        );
    }
    if uses(&text, "/EmbeddedFile") {
        inside.add(
            Status::Warning,
            "Attached file",
            "Another file is tucked inside the document",
        );
    }
    links(&text, inside);
    if uses(&text, "/Encrypt") {
        inside.limit = Some("This PDF is locked, so much of it could not be read.".to_string());
    } else if !all {
        inside.limit = Some("Some compressed parts of this PDF could not be read.".to_string());
    }
}
