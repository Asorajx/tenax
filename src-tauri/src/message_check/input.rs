// Works out what was given: a whole email, with its headers, or just the text of a message.

use std::borrow::Cow;

use mail_parser::{Message, MessageParser, MessagePart, PartKind};

use crate::email_headers::parser::Headers;
use crate::email_scam::content::{self, Source};
use crate::qr_scam::payload::clean;

pub struct Attachment {
    pub name: String,
    // Whether the name held hidden or direction-changing characters.
    pub disguised: bool,
    pub kind: String,
    pub size: usize,
}

// A file that can be handed to another tool.
pub struct File<'a> {
    pub name: String,
    pub bytes: Cow<'a, [u8]>,
}

// The attachments of an email. Pictures shown inside it have no name, and are not attachments.
fn listed<'a>(message: &'a Message<'_>) -> impl Iterator<Item = MessagePart<'a>> {
    message.attachments().filter(|part| !unnamed_inline(part))
}

fn unnamed_inline(part: &MessagePart) -> bool {
    matches!(part.kind(), PartKind::InlineBinary) && part.attachment_name().is_none()
}

fn name_of(part: &MessagePart) -> (String, bool) {
    let fallback = if part.is_message() {
        "Attached email.eml"
    } else {
        "Unnamed file"
    };
    clean(part.attachment_name().unwrap_or(fallback))
}

// Every file in an email: its attachments, then the PNG and JPEG pictures shown inside it, which can
// hold QR codes.
pub fn files<'a>(message: &'a Message<'_>) -> Vec<File<'a>> {
    // The library does not count these as attachments, so every part is looked at.
    let pictures = message
        .parts()
        .filter(|part| unnamed_inline(part))
        .map(|part| part.decoded())
        .filter(|bytes| is_picture(bytes))
        .enumerate()
        .map(|(index, bytes)| File {
            name: format!("Picture {} in the message", index + 1),
            bytes,
        });
    listed(message)
        .map(|part| File {
            name: name_of(&part).0,
            bytes: part.decoded(),
        })
        .chain(pictures)
        .collect()
}

pub fn is_picture(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x89, b'P', b'N', b'G']) || bytes.starts_with(&[0xFF, 0xD8, 0xFF])
}

// The files of a saved email. Text without headers has none.
pub fn email(bytes: &[u8]) -> Option<Message<'_>> {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    starts_with_headers(String::from_utf8_lossy(bytes).trim_start())
        .then(|| MessageParser::default().parse(bytes))
        .flatten()
}

pub struct Input {
    pub source: Source,
    // Only a whole email has headers.
    pub headers: Option<Headers>,
    pub from: Option<String>,
    pub attachments: Vec<Attachment>,
}

// Header names that mail programs write at the top of an email.
const KNOWN: &[&str] = &[
    "from",
    "to",
    "subject",
    "date",
    "received",
    "return-path",
    "reply-to",
    "message-id",
    "authentication-results",
    "received-spf",
    "delivered-to",
    "mime-version",
    "content-type",
    "sent",
    "cc",
    "dkim-signature",
    "arc-seal",
    "x-received",
];

// Whether the text starts with a block of email headers, rather than a message that happens to
// contain a colon.
fn starts_with_headers(text: &str) -> bool {
    let first = text.lines().next().unwrap_or("");
    let starts_like_one = first
        .split_once(':')
        .is_some_and(|(name, _)| !name.is_empty() && !name.contains(char::is_whitespace));
    if !starts_like_one {
        return false;
    }
    let headers = Headers::parse(text);
    let has = |name: &str| headers.first(name).is_some();
    (has("From") || has("Received") || has("Authentication-Results"))
        && KNOWN.iter().filter(|name| has(name)).count() >= 2
}

fn size_of_file_kind(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
        Some("Outlook .msg files cannot be read. Save the email as .eml instead.")
    } else if bytes.iter().take(4096).any(|&byte| byte == 0)
        || bytes.starts_with(b"%PDF")
        || bytes.starts_with(b"PK")
        || bytes.starts_with(&[0x89, b'P', b'N', b'G'])
        || bytes.starts_with(&[0xFF, 0xD8, 0xFF])
    {
        Some("That is not a message. Add a saved email (.eml) or a text file.")
    } else {
        None
    }
}

pub fn read(bytes: &[u8]) -> Result<Input, String> {
    if let Some(problem) = size_of_file_kind(bytes) {
        return Err(problem.to_string());
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim_start();

    if !starts_with_headers(text) {
        // Only the text of a message, such as a text message or part of an email.
        let encoded = text
            .to_ascii_lowercase()
            .contains("content-transfer-encoding: base64");
        return Ok(Input {
            source: Source {
                body: content::decode_quoted_printable(text),
                subject: None,
                has_headers: false,
                encoded,
            },
            headers: None,
            from: None,
            attachments: Vec::new(),
        });
    }

    let message = MessageParser::default()
        .parse(bytes)
        .ok_or("Tenax could not read this email.")?;

    // The HTML is what a reader sees, so it is checked when there is one.
    let parts = |wanted_html: bool| -> String {
        message
            .parts()
            .filter(|part| {
                if wanted_html {
                    part.in_html_body() && matches!(part.kind(), PartKind::Html)
                } else {
                    part.in_text_body() && matches!(part.kind(), PartKind::Text)
                }
            })
            .filter_map(|part| part.text())
            .collect::<Vec<_>>()
            .join("\n")
    };
    let mut body = parts(true);
    if body.trim().is_empty() {
        body = parts(false);
    }

    let attachments = listed(&message)
        .map(|part| {
            let kind = part.content_type().map_or_else(
                || "unknown type".to_string(),
                |kind| match kind.subtype() {
                    Some(subtype) => format!("{}/{subtype}", kind.ctype()),
                    None => kind.ctype().to_string(),
                },
            );
            let (name, disguised) = name_of(&part);
            Attachment {
                name,
                disguised,
                kind,
                size: part.decoded_len(),
            }
        })
        .collect();

    let headers = Headers::parse(text);
    let from = headers
        .first("From")
        .is_some()
        .then(|| {
            message.from().and_then(|list| {
                let mailbox = list.mailboxes().next()?;
                let address = mailbox.address().unwrap_or("");
                Some(match mailbox.name() {
                    Some(name) => format!("{name} <{address}>"),
                    None => address.to_string(),
                })
            })
        })
        .flatten()
        .map(|from| clean(&from).0);

    Ok(Input {
        source: Source {
            body,
            subject: message.subject().map(str::to_string),
            has_headers: true,
            encoded: false,
        },
        headers: Some(headers),
        from,
        attachments,
    })
}
