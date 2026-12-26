// Message Checker: one check for an email, a text message or a chat message. It runs entirely on
// this PC. The message is only read as data: nothing is opened, followed, run, saved or logged.
//
// input.rs       works out what was given and reads an email's parts
// attachments.rs lists attached files by name and type, without opening them
// highlight.rs   marks the flagged wording and links in the text on screen
//
// The wording and link checks are in email_scam, and the sender checks in email_headers.

mod attachments;
mod highlight;
mod input;

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use input::read as read_input;

use serde::Serialize;
use sha2::{Digest, Sha256};
use tauri::ipc::{InvokeBody, Request, Response};

use crate::email_scam::{self, findings::Card};
use crate::file_check::names::size;
use crate::finding::{Finding, Status, Verdict};
use crate::url_check::{Link, linked};

// An email with its attachments can be a few megabytes. More than this is refused.
const MAX_BYTES: usize = 10_000_000;

// The most text checked. Messages are far shorter than this.
const MAX_TEXT: usize = 1_000_000;

// The most links shown with their own breakdown.
const MAX_LINKS: usize = 10;

// A file in the email, in the order message_file counts them.
#[derive(Serialize)]
pub struct Attached {
    pub name: String,
    pub size: String,
    pub picture: bool,
}

#[derive(Serialize)]
pub struct MessageReport {
    pub verdict: Verdict,
    // Every card, for the activity log. Each link below says which ones are its own.
    pub findings: Vec<Finding>,
    pub email: bool,
    pub from: Option<String>,
    // Whether the first line shown is the subject.
    pub subject: bool,
    pub segments: Vec<highlight::Segment>,
    pub marks: Vec<highlight::Mark>,
    // The text shown was cut because it is very long.
    pub cut: bool,
    pub links: Vec<Link>,
    // Links beyond the most that are shown.
    pub unlisted: usize,
    pub files: Vec<Attached>,
}

// The most links and the most text of an email kept in a case.
const CASE_LINKS: usize = 20;
const CASE_TEXT: usize = 4000;

// What Investigate keeps about a saved email.
pub(crate) struct Facts {
    // The sender's own date, in milliseconds since 1970. Anyone can write any date.
    pub time: Option<i64>,
    pub fields: Vec<(String, String)>,
}

pub(crate) fn facts(bytes: &[u8]) -> Result<Facts, String> {
    let report = analyse(bytes)?;
    let message = input::email(bytes)
        .ok_or("That is not a saved email. Its headers, such as From and Date, are missing.")?;
    let read = input::read(bytes)?;
    let headers = read.headers.as_ref();

    let mut fields: Vec<(String, String)> = Vec::new();
    let mut add = |name: &str, value: &str| {
        let value = value.trim();
        if !value.is_empty() {
            fields.push((name.to_string(), value.to_string()));
        }
    };
    let address = |list: Option<mail_parser::AddressList>| {
        list.and_then(|list| list.mailboxes().next())
            .and_then(|mailbox| mailbox.address())
            .unwrap_or_default()
            .to_lowercase()
    };
    add("From", read.from.as_deref().unwrap_or_default());
    add("Sender address", &address(message.from()));
    add("Recipient address", &address(message.to()));
    add("Subject", message.subject().unwrap_or_default());
    for name in ["Date", "Reply-To", "Return-Path", "Message-ID"] {
        let label = if name == "Date" {
            "Date as written"
        } else {
            name
        };
        add(
            label,
            headers.and_then(|all| all.first(name)).unwrap_or_default(),
        );
    }
    let scan = email_scam::scan(&read.source);
    for item in scan.links.items.iter().take(CASE_LINKS) {
        add("Link", &item.url);
    }
    for file in input::files(&message).iter().take(MAX_FILES) {
        let fingerprint: String = Sha256::digest(&file.bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        add(
            "Attachment",
            &format!(
                "{} · {} · SHA-256 {fingerprint}",
                file.name,
                size(file.bytes.len())
            ),
        );
    }
    let text: String = scan.content.readable.chars().take(CASE_TEXT).collect();
    add("Text", &text);
    // These are Tenax's own judgement, so they are named apart from what the email says.
    add("Suggested by Tenax", &report.verdict.headline);
    for finding in &report.findings {
        if matches!(finding.status, Status::Risk | Status::Warning) {
            add(&format!("Suggested: {}", finding.title), &finding.summary);
        }
    }

    Ok(Facts {
        time: message.date().map(|date| date.to_timestamp() * 1000),
        fields,
    })
}

// Called from the interface with invoke("check_message", bytes).
#[tauri::command]
pub fn check_message(request: Request<'_>) -> Result<MessageReport, String> {
    let InvokeBody::Raw(bytes) = request.body() else {
        return Err("Tenax could not read this message.".to_string());
    };
    // The message of a panic can repeat what was being read, so a failure becomes a plain error.
    std::panic::catch_unwind(|| analyse(bytes))
        .unwrap_or_else(|_| Err("Tenax could not read this message.".to_string()))
}

// The most files offered to the other tools.
const MAX_FILES: usize = 20;

fn attached(bytes: &[u8]) -> Vec<Attached> {
    let Some(message) = input::email(bytes) else {
        return Vec::new();
    };
    input::files(&message)
        .into_iter()
        .take(MAX_FILES)
        .map(|file| Attached {
            picture: input::is_picture(&file.bytes),
            size: size(file.bytes.len()),
            name: file.name,
        })
        .collect()
}

// Called from the interface with invoke("message_file", bytes) and the file's number. Hands one file
// out of an email to another tool. It stays in memory and is never written to disk.
#[tauri::command]
pub fn message_file(request: Request<'_>) -> Result<Response, String> {
    let problem = || "Tenax could not take that file out of the email.".to_string();
    let InvokeBody::Raw(bytes) = request.body() else {
        return Err(problem());
    };
    let index: usize = request
        .headers()
        .get("x-index")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .ok_or_else(problem)?;
    std::panic::catch_unwind(|| file_at(bytes, index))
        .ok()
        .flatten()
        .map(Response::new)
        .ok_or_else(problem)
}

fn file_at(bytes: &[u8], index: usize) -> Option<Vec<u8>> {
    if bytes.len() > MAX_BYTES || index >= MAX_FILES {
        return None;
    }
    let message = input::email(bytes)?;
    input::files(&message)
        .get(index)
        .map(|file| file.bytes.to_vec())
}

fn analyse(bytes: &[u8]) -> Result<MessageReport, String> {
    if bytes.len() > MAX_BYTES {
        return Err("That file is too large to check. The most is 10 MB.".to_string());
    }
    let message = input::read(bytes)?;
    if message.source.body.len() > MAX_TEXT {
        return Err("That is too much text to check.".to_string());
    }

    let scan = email_scam::scan(&message.source);
    let files = attachments::card(&message.attachments);
    let sender = message
        .headers
        .as_ref()
        .map(crate::email_headers::sender_findings)
        .unwrap_or_default();

    // With nothing but headers, there is no text to judge.
    let has_text = scan.content.words >= email_scam::MIN_WORDS || !scan.links.items.is_empty();
    if !has_text && sender.is_empty() && files.is_none() {
        return Err("There is too little text to check.".to_string());
    }

    let (segments, marks, cut) = highlight::mark(&scan);

    // The delivery path is only background, so it does not count towards the result.
    let mut cards: Vec<Card> = sender
        .into_iter()
        .map(|finding| Card {
            finding,
            limited: false,
        })
        .collect();
    if has_text {
        cards.extend(scan.cards);
    }
    if let Some(finding) = files {
        cards.push(Card {
            finding,
            limited: false,
        });
    }
    let path = cards.iter().position(|card| card.finding.id == "path");
    let path = path.map(|at| (at, cards.remove(at)));
    let mut verdict = email_scam::findings::verdict(&cards);
    if let Some((at, card)) = path {
        cards.insert(at, card);
    }
    if verdict.status == Status::Info {
        verdict.detail = match (message.headers.is_some(), has_text) {
            (true, true) => "The text, links and sender details were checked. Finding nothing does not rule out a scam.",
            (true, false) => "Only the headers were checked.",
            (false, _) => "Only the message text was checked, not who sent it. Finding nothing does not rule out a scam.",
        }
        .to_string();
    }

    let mut findings: Vec<Finding> = cards.into_iter().map(|card| card.finding).collect();
    let unlisted = scan.links.items.len().saturating_sub(MAX_LINKS);
    let mut links = Vec::new();
    for (index, item) in scan.links.items.iter().take(MAX_LINKS).enumerate() {
        let mut link = linked(&item.url, index + 1, &mut findings);
        // The message's own link check says how serious it is here.
        link.status = item.status;
        links.push(link);
    }
    // The links are listed one by one below the card, so the card does not list them again.
    for finding in &mut findings {
        if finding.id == "links" {
            finding.urls.clear();
        }
    }

    Ok(MessageReport {
        subject: message.source.subject.is_some(),
        verdict,
        findings,
        email: message.headers.is_some(),
        from: message.from,
        segments,
        marks,
        cut,
        links,
        unlisted,
        files: attached(bytes),
    })
}
