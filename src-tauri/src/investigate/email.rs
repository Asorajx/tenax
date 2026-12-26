// Reads a saved email into the case as one entry on the timeline. It is written in the same shape
// as a log entry, so search, marks, indicators and the report work on it too. Nothing in the email
// is opened, followed or run.

use std::fmt::Write;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use super::report;
use crate::message_check::{self, Facts};

// Message Checker's own limit.
const MAX_BYTES: u64 = 10_000_000;

fn escaped(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\'', "&apos;")
}

fn entry(facts: &Facts, now: i64) -> String {
    let time = report::date(facts.time.unwrap_or(now))
        .replacen(' ', "T", 1)
        .replace(" UTC", "Z");
    let mut fields = String::new();
    if facts.time.is_none() {
        fields.push_str(
            "<Data Name='Date'>None given. Placed at the time the email was added.</Data>",
        );
    }
    for (name, value) in &facts.fields {
        let _ = write!(
            fields,
            "<Data Name='{}'>{}</Data>",
            escaped(name),
            escaped(value)
        );
    }
    format!(
        "<Event><System><Provider Name='Email'/><EventID>0</EventID><Level>0</Level>\
         <TimeCreated SystemTime='{time}'/><EventRecordID>1</EventRecordID>\
         <Channel>Email</Channel><Computer></Computer></System>\
         <EventData>{fields}</EventData></Event>"
    )
}

// Hands the email to the case. Returns why it could not be read, if it could not.
pub fn read(path: &Path, each: &mut dyn FnMut(&str) -> bool) -> Option<String> {
    let unreadable = || Some("The email could not be read.".to_string());
    if fs::metadata(path).map_or(true, |file| file.len() > MAX_BYTES) {
        return Some("That email is too large to read. The most is 10 MB.".to_string());
    }
    let Ok(bytes) = fs::read(path) else {
        return unreadable();
    };
    // The message of a panic can repeat what was being read, so it becomes a plain problem.
    match std::panic::catch_unwind(|| message_check::facts(&bytes)) {
        Ok(Ok(facts)) => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |time| time.as_millis() as i64);
            each(&entry(&facts, now));
            None
        }
        Ok(Err(problem)) => Some(problem),
        Err(_) => unreadable(),
    }
}

// =========================
// Tests
// =========================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigate::event;

    const SCAM: &str = "From: PayPal Security <alert@paypa1-check.example>\r\n\
To: sam@example.com\r\n\
Subject: Your account <locked> & 'limited'\r\n\
Date: Fri, 2 Jan 2026 08:30:00 +0800\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=b\r\n\
\r\n\
--b\r\n\
Content-Type: text/plain\r\n\
\r\n\
Urgent: verify your password now or your account will be closed.\r\n\
Sign in at http://paypa1-check.example/login\r\n\
--b\r\n\
Content-Type: application/octet-stream\r\n\
Content-Disposition: attachment; filename=invoice.pdf.exe\r\n\
\r\n\
abc\r\n\
--b--\r\n";

    #[test]
    fn an_email_becomes_one_entry() {
        let facts = message_check::facts(SCAM.as_bytes()).unwrap();
        let found = event::parse(&entry(&facts, 0)).unwrap();
        // The sender's own date, in UTC.
        assert_eq!(found.time, 1_767_313_800_000);
        assert_eq!((found.code, found.channel.as_str()), (0, "Email"));
        assert_eq!(
            found.field(&["Sender address"]),
            "alert@paypa1-check.example"
        );
        assert_eq!(found.field(&["Recipient address"]), "sam@example.com");
        assert_eq!(
            found.field(&["Subject"]),
            "Your account <locked> & 'limited'"
        );
        assert_eq!(found.field(&["Link"]), "http://paypa1-check.example/login");
        // The fingerprint of "abc".
        assert!(
            found
                .field(&["Attachment"])
                .contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert!(!found.field(&["Suggested by Tenax"]).is_empty());
        assert!(event::summary(&found).starts_with("Email from alert@paypa1-check.example: Your"));
    }

    #[test]
    fn text_without_headers_is_not_an_email() {
        assert!(message_check::facts(b"Hello there").is_err());
        assert!(message_check::facts(b"\0\0\0").is_err());
    }
}
