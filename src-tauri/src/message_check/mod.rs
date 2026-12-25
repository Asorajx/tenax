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
use tauri::ipc::{InvokeBody, Request};

use crate::email_scam::{self, findings::Card};
use crate::finding::{Finding, Status, Verdict};
use crate::url_check::Breakdown;

// An email with its attachments can be a few megabytes. More than this is refused.
const MAX_BYTES: usize = 10_000_000;

// The most text checked. Messages are far shorter than this.
const MAX_TEXT: usize = 1_000_000;

// The most links shown with their own breakdown.
const MAX_LINKS: usize = 10;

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
}

#[derive(Serialize)]
pub struct Link {
    pub url: String,
    pub status: Status,
    pub host: String,
    pub cards: Vec<String>,
    pub breakdown: Option<Breakdown>,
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
        // Each link gets the same breakdown and cards as in the URL Checker.
        let report = crate::url_check::analyse(&item.url).ok();
        let mut own = Vec::new();
        let mut host = item.url.clone();
        let mut breakdown = None;
        if let Some(report) = report {
            for mut finding in report.findings {
                finding.id = format!("link-{}-{}", index + 1, finding.id);
                own.push(finding.id.clone());
                findings.push(finding);
            }
            if let Some(found) = &report.breakdown {
                host = found.host.clone();
            }
            breakdown = report.breakdown;
        }
        links.push(Link {
            url: item.url.clone(),
            status: item.status,
            host,
            cards: own,
            breakdown,
        });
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
    })
}
