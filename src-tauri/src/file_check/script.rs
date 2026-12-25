// Scripts and web pages, read as text. Nothing is run. These look for the ways such files are
// commonly used to harm: fetching and running something, hiding what they do, or asking for a
// password.

use super::{Inside, kind};
use crate::email_scam::content::{self, Element};
use crate::finding::Status;

// The most text looked at.
const MAX_TEXT: usize = 2_000_000;

const SCRIPTS: &[&str] = &[
    "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "sh", "py",
];

pub fn is_script(ending: &str) -> bool {
    SCRIPTS.contains(&ending)
}

// Ways a script fetches something from the internet, and ways it then runs it.
const FETCHES: &[&str] = &[
    "downloadstring",
    "downloadfile",
    "invoke-webrequest",
    "invoke-restmethod",
    "iwr ",
    "irm ",
    "curl ",
    "curl.exe",
    "wget ",
    "bitsadmin",
    "certutil -urlcache",
    "msxml2.xmlhttp",
    "winhttp.winhttprequest",
    "urlmon",
];
const RUNS: &[&str] = &[
    "invoke-expression",
    "iex ",
    "iex(",
    "|iex",
    "start-process",
    "wscript.shell",
    "shell.application",
    "shellexecute",
    ".exec(",
    ".run ",
    ".run(",
    "eval(",
    "&& start",
    "call %temp%",
    "start /b",
];
const HIDES: &[&str] = &[
    "-encodedcommand",
    " -enc ",
    "frombase64string",
    "-windowstyle hidden",
    "-w hidden",
    "string.fromcharcode",
    "unescape(",
    "atob(",
];
const WEAKENS: &[&str] = &[
    "set-mppreference",
    "add-mppreference",
    "disableantispyware",
    "netsh advfirewall set",
    "vssadmin delete",
    "bcdedit /set",
    "wevtutil cl",
];

fn any(text: &str, list: &[&str]) -> bool {
    list.iter().any(|sign| text.contains(sign))
}

fn commands(lower: &str, inside: &mut Inside) {
    let (fetches, runs, hides) = (any(lower, FETCHES), any(lower, RUNS), any(lower, HIDES));
    if fetches && runs {
        inside.add(
            Status::Risk,
            "Downloads and runs",
            "It fetches something from the internet and runs it",
        );
    } else if fetches {
        inside.add(
            Status::Warning,
            "Downloads",
            "It fetches something from the internet",
        );
    }
    if any(lower, WEAKENS) {
        inside.add(
            Status::Risk,
            "Turns off protection",
            "It changes or removes a safeguard of this PC",
        );
    }
    if hides {
        let status = if fetches || runs {
            Status::Risk
        } else {
            Status::Warning
        };
        inside.add(
            status,
            "Hides what it does",
            "Part of it is disguised or kept out of sight",
        );
    }
}

fn page(text: &str, inside: &mut Inside) {
    let read = content::read(text, None);
    let lower = text.to_ascii_lowercase();
    let password = lower.contains("type=\"password\"")
        || lower.contains("type='password'")
        || lower.contains("type=password");
    let mut sends_away = false;
    for element in &read.elements {
        match element {
            Element::Form { action, .. } => {
                if let Some(action) = action {
                    let web = action.to_ascii_lowercase();
                    if web.starts_with("http") {
                        sends_away = true;
                        inside.link(action);
                    }
                }
            }
            Element::Refresh { target } => {
                inside.add(
                    Status::Warning,
                    "Sends you elsewhere",
                    "It moves to another page when opened",
                );
                inside.link(target);
            }
            Element::Script | Element::Frame => {}
        }
    }
    if password {
        inside.add(
            if sends_away {
                Status::Risk
            } else {
                Status::Warning
            },
            "Asks for a password",
            if sends_away {
                "A sign-in page in a file, which sends what you type to a website"
            } else {
                "A sign-in page that arrived as a file"
            },
        );
    }
    // A file that builds another file out of text inside itself and saves it.
    if lower.contains("new blob(")
        && (lower.contains("atob(") || lower.contains("createobjecturl"))
        && lower.contains(".download")
    {
        inside.add(
            Status::Risk,
            "Builds a hidden download",
            "It puts a file together from its own text and saves it",
        );
    }
    if lower.contains("<script") {
        inside.add(
            Status::Info,
            "Script",
            "The page carries code that runs in a browser",
        );
    }
    for link in &read.links {
        inside.link(&link.href);
    }
}

pub fn read(bytes: &[u8], web: bool, inside: &mut Inside) {
    let Some(text) = kind::as_text(bytes, MAX_TEXT) else {
        inside.limit = Some("This file could not be read as text.".to_string());
        return;
    };
    let lower = text.to_lowercase();
    if web {
        page(&text, inside);
    }
    commands(&lower, inside);
    if !web {
        for word in crate::qr_scam::payload::links_in(&text) {
            inside.link(word.trim_end_matches(['\'', '"', ')', ';']));
        }
    }
    if bytes.len() > MAX_TEXT {
        inside.limit = Some("Only the start of this long file was read.".to_string());
    }
}
