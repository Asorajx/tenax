// Turns the XML of one Windows event into named values, a one-line summary and a safe-to-show
// copy of its fields. Nothing here touches Windows or the database.

use quick_xml::events::{BytesStart, Event as Xml};
use quick_xml::{Reader, XmlVersion};

// The longest value kept from one field. Scripts can be very long.
const LONGEST: usize = 32_000;

pub const HIDDEN: &str = "[hidden]";

#[derive(Debug, Default)]
pub struct Event {
    pub record: i64,
    // Milliseconds since 1970, UTC, and the time exactly as the log wrote it.
    pub time: i64,
    pub time_text: String,
    pub provider: String,
    pub code: u32,
    pub level: u8,
    pub channel: String,
    pub computer: String,
    pub fields: Vec<(String, String)>,
}

impl Event {
    // The first of the named fields that has a value. "-" is how Windows writes "none".
    pub fn field(&self, names: &[&str]) -> &str {
        names
            .iter()
            .filter_map(|name| self.fields.iter().find(|(key, _)| key == name))
            .map(|(_, value)| value.as_str())
            .find(|value| !value.is_empty() && *value != "-")
            .unwrap_or_default()
    }
}

fn attribute(element: &BytesStart, name: &str) -> String {
    element
        .attributes()
        .flatten()
        .find(|item| item.key.local_name().as_ref() == name)
        .and_then(|item| item.normalized_value(XmlVersion::Implicit1_0).ok())
        .map(|value| value.into_owned())
        .unwrap_or_default()
}

// Days since 1970 for a date, counting leap years the way the calendar does.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

// Reads a time such as 2026-12-01T09:14:02.1234567Z.
fn milliseconds(text: &str) -> Option<i64> {
    let number = |from: usize, to: usize| text.get(from..to)?.parse::<i64>().ok();
    let seconds = days(number(0, 4)?, number(5, 7)?, number(8, 10)?) * 86_400
        + number(11, 13)? * 3600
        + number(14, 16)? * 60
        + number(17, 19)?;
    let fraction: String = text
        .get(19..)?
        .strip_prefix('.')
        .unwrap_or_default()
        .chars()
        .take_while(char::is_ascii_digit)
        .chain("000".chars())
        .take(3)
        .collect();
    Some(seconds * 1000 + fraction.parse::<i64>().ok()?)
}

pub fn parse(text: &str) -> Option<Event> {
    let mut reader = Reader::from_str(text);
    let mut event = Event::default();
    // The names of the open elements, and the text of the innermost one.
    let mut open: Vec<String> = Vec::new();
    let mut value = String::new();
    // Set for a field of the event's own data, with its name.
    let mut field: Option<String> = None;

    loop {
        match reader.read_event().ok()? {
            Xml::Start(element) => {
                let name = element.local_name().as_ref().to_string();
                let inside_data = open
                    .iter()
                    .any(|name| name == "EventData" || name == "UserData");
                value.clear();
                field = inside_data.then(|| {
                    let given = attribute(&element, "Name");
                    if given.is_empty() {
                        name.clone()
                    } else {
                        given
                    }
                });
                header(&mut event, &name, &element);
                open.push(name);
            }
            Xml::Empty(element) => {
                let name = element.local_name().as_ref().to_string();
                header(&mut event, &name, &element);
                // An empty field, written as <Data Name='x'/>.
                let given = attribute(&element, "Name");
                if name == "Data" && !given.is_empty() {
                    event.fields.push((given, String::new()));
                }
            }
            Xml::Text(part) => push(&mut value, &part.xml10_content()),
            Xml::CData(part) => push(&mut value, &part.xml10_content()),
            Xml::GeneralRef(reference) => match reference.resolve_char_ref().ok()? {
                Some(character) => push(&mut value, &character.to_string()),
                None => push(
                    &mut value,
                    match &*reference.xml10_content() {
                        "amp" => "&",
                        "lt" => "<",
                        "gt" => ">",
                        "quot" => "\"",
                        "apos" => "'",
                        _ => "",
                    },
                ),
            },
            Xml::End(_) => {
                let name = open.pop()?;
                if let Some(field) = field.take() {
                    event.fields.push((field, std::mem::take(&mut value)));
                } else if open.last().is_some_and(|parent| parent == "System") {
                    match name.as_str() {
                        "EventID" => event.code = value.trim().parse().ok()?,
                        "Level" => event.level = value.trim().parse().unwrap_or(0),
                        "EventRecordID" => event.record = value.trim().parse().unwrap_or(0),
                        "Channel" => event.channel = value.trim().to_string(),
                        "Computer" => event.computer = value.trim().to_string(),
                        _ => {}
                    }
                }
                value.clear();
            }
            Xml::Eof => break,
            _ => {}
        }
    }
    // A log without these two is not a Windows event.
    (!event.time_text.is_empty() && !event.provider.is_empty()).then_some(event)
}

// The values the System part of an event keeps in attributes.
fn header(event: &mut Event, name: &str, element: &BytesStart) {
    if name == "Provider" {
        event.provider = attribute(element, "Name");
    } else if name == "TimeCreated" {
        event.time_text = attribute(element, "SystemTime");
        event.time = milliseconds(&event.time_text).unwrap_or(0);
    }
}

fn push(value: &mut String, part: &str) {
    if value.len() + part.len() <= LONGEST {
        value.push_str(part);
    }
}

// The first line of a value, cut to a length that fits a list.
fn short(value: &str) -> String {
    let line = value.lines().map(str::trim).find(|line| !line.is_empty());
    let line = line.unwrap_or_default();
    match line.char_indices().nth(160) {
        Some((at, _)) => format!("{}…", &line[..at]),
        None => line.to_string(),
    }
}

pub fn summary(event: &Event) -> String {
    let get = |names: &[&str]| short(event.field(names));
    let provider = event.provider.as_str();
    let security = provider == "Microsoft-Windows-Security-Auditing";
    let defender = provider == "Microsoft-Windows-Windows Defender";
    match (event.code, provider) {
        (1102, "Microsoft-Windows-Eventlog") => {
            format!("Security log cleared by {}", get(&["SubjectUserName"]))
        }
        (104, "Microsoft-Windows-Eventlog") => format!(
            "{} log cleared by {}",
            get(&["Channel"]),
            get(&["SubjectUserName"])
        ),
        (4624, _) if security => format!(
            "Signed in: {} (type {}) {}",
            get(&["TargetUserName"]),
            get(&["LogonType"]),
            get(&["IpAddress"])
        ),
        (4625, _) if security => format!(
            "Sign-in failed: {} {}",
            get(&["TargetUserName"]),
            get(&["IpAddress"])
        ),
        (4720, _) if security => format!(
            "Account created: {} by {}",
            get(&["TargetUserName"]),
            get(&["SubjectUserName"])
        ),
        (4732, _) if security => format!(
            "Member added to group {}: {}",
            get(&["TargetUserName"]),
            get(&["MemberName", "MemberSid"])
        ),
        (4697, _) if security => format!(
            "Service installed: {} {}",
            get(&["ServiceName"]),
            get(&["ServiceFileName"])
        ),
        (4698, _) if security => format!("Scheduled task created: {}", get(&["TaskName"])),
        (7045, "Service Control Manager") => format!(
            "Service installed: {} {}",
            get(&["ServiceName"]),
            get(&["ImagePath"])
        ),
        (1116, _) if defender => format!(
            "Defender found {}: {}",
            get(&["Threat Name"]),
            get(&["Path"])
        ),
        (1117, _) if defender => format!(
            "Defender acted on {}: {}",
            get(&["Threat Name"]),
            get(&["Action Name"])
        ),
        (5001, _) if defender => "Defender real-time protection was turned off".to_string(),
        (0, "Email") => format!(
            "Email from {}: {}",
            get(&["Sender address", "From"]),
            get(&["Subject"])
        ),
        // A result added from another tool.
        (0, _) => format!("{provider}: {}", get(&["Title"])),
        (4104, "Microsoft-Windows-PowerShell") => {
            format!("PowerShell script: {}", get(&["ScriptBlockText"]))
        }
        _ => {
            let parts: Vec<String> = event
                .fields
                .iter()
                .filter(|(_, value)| !value.trim().is_empty() && value != "-")
                .take(3)
                .map(|(name, value)| format!("{name}: {}", short(value)))
                .collect();
            if parts.is_empty() {
                format!("{provider} event {}", event.code)
            } else {
                parts.join(" · ")
            }
        }
    }
    .trim()
    .to_string()
}

// =========================
// Likely secrets
// =========================

// Words that name a secret, as a field, a setting or a command option.
const SECRETS: [&str; 8] = [
    "password", "passwd", "pwd", "secret", "token", "apikey", "api_key", "api-key",
];

fn names_secret(word: &str) -> bool {
    let word = word.to_ascii_lowercase();
    SECRETS.iter().any(|secret| word.contains(secret))
}

// Hides the values that look like passwords or keys. shortcut: this goes by the usual ways they
// are written, so it misses a secret with nothing next to it to say what it is.
pub fn hide(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    // Set when the next word is the secret itself, as in "-Password hunter2".
    let mut next = false;
    let mut words = text.split_inclusive(char::is_whitespace).peekable();
    while let Some(piece) = words.next() {
        let word = piece.trim_end();
        let space = &piece[word.len()..];
        if word.is_empty() {
            out.push_str(piece);
            continue;
        }
        let lower = word.to_ascii_lowercase();
        let assigned = word
            .char_indices()
            .find(|&(at, c)| (c == '=' || c == ':') && names_secret(&word[..at]));
        let shown = if next && !word.starts_with(['-', '/', '=', ':']) {
            next = false;
            HIDDEN.to_string()
        } else if next && matches!(word, "=" | ":") {
            word.to_string()
        } else if let Some((at, _)) = assigned {
            // "password=x", or "password:" with the value in the next word.
            next = at + 1 == word.len();
            if next {
                word.to_string()
            } else {
                format!("{}{HIDDEN}", &word[..=at])
            }
        } else if let Some((start, rest)) = word.split_once("://")
            && let Some((user, host)) = rest.split_once('@')
            && let Some((name, _)) = user.split_once(':')
        {
            // A password inside a web address.
            format!("{start}://{name}:{HIDDEN}@{host}")
        } else {
            let option = lower.starts_with(['-', '/']) && names_secret(&lower);
            next = option
                || matches!(lower.as_str(), "bearer" | "basic" | "-asplaintext")
                || lower.ends_with("convertto-securestring")
                || (names_secret(&lower)
                    && words.peek().is_some_and(|w| w.starts_with(['=', ':'])));
            word.to_string()
        };
        out.push_str(&shown);
        out.push_str(space);
    }
    out
}

// A field's value as it is shown before the user asks to see hidden ones.
pub fn shown(name: &str, value: &str) -> String {
    let secret_field = names_secret(name) && !name.eq_ignore_ascii_case("TokenElevationType");
    if secret_field && !value.is_empty() && value != "-" && !value.starts_with("%%") {
        HIDDEN.to_string()
    } else {
        hide(value)
    }
}

// =========================
// Tests
// =========================

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample(code: u32, time: &str, data: &str) -> String {
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
             <Provider Name='Microsoft-Windows-Security-Auditing' Guid='{{1}}'/>\
             <EventID>{code}</EventID><Level>0</Level>\
             <TimeCreated SystemTime='{time}'/><EventRecordID>7</EventRecordID><Correlation/>\
             <Channel>Security</Channel><Computer>TEST-PC</Computer></System>\
             <EventData>{data}</EventData></Event>"
        )
    }

    #[test]
    fn an_event_is_read_into_its_parts() {
        let data = "<Data Name='TargetUserName'>sam &amp; co&#33;</Data>\
                    <Data Name='IpAddress'>-</Data><Data Name='LogonType'>2</Data><Data Name='Empty'/>";
        let event = parse(&sample(4625, "2026-12-01T09:14:02.1234567Z", data)).unwrap();
        assert_eq!(event.code, 4625);
        assert_eq!(event.record, 7);
        assert_eq!(event.time, 1_796_116_442_123);
        assert_eq!(event.computer, "TEST-PC");
        assert_eq!(event.field(&["TargetUserName"]), "sam & co!");
        assert_eq!(event.field(&["IpAddress"]), "");
        assert_eq!(summary(&event), "Sign-in failed: sam & co!");
    }

    #[test]
    fn user_data_and_unknown_events_are_read() {
        let text = "<Event><System><Provider Name='Microsoft-Windows-Eventlog'/><EventID>1102</EventID>\
                    <TimeCreated SystemTime='1970-01-02T00:00:00Z'/></System><UserData>\
                    <LogFileCleared xmlns='x'><SubjectUserName>sam</SubjectUserName></LogFileCleared>\
                    </UserData></Event>";
        let event = parse(text).unwrap();
        assert_eq!(event.time, 86_400_000);
        assert_eq!(summary(&event), "Security log cleared by sam");
        let other = parse(&sample(9999, "2026-01-01T00:00:00Z", "<Data>one</Data>")).unwrap();
        assert_eq!(summary(&other), "Data: one");
        assert!(parse("not xml <").is_none());
        assert!(parse("<Event/>").is_none());
    }

    #[test]
    fn likely_secrets_are_hidden() {
        for (from, to) in [
            (
                "app.exe -Password hunter2 -Verbose",
                "app.exe -Password [hidden] -Verbose",
            ),
            ("set PASSWORD=hunter2", "set PASSWORD=[hidden]"),
            ("password: hunter2 ok", "password: [hidden] ok"),
            ("$token = 'abc'", "$token = [hidden]"),
            (
                "GET https://sam:hunter2@example.com/x",
                "GET https://sam:[hidden]@example.com/x",
            ),
            (
                "Authorization: Bearer abc.def",
                "Authorization: Bearer [hidden]",
            ),
            ("nothing to see at 10:30", "nothing to see at 10:30"),
            ("line one\r\nline two", "line one\r\nline two"),
        ] {
            assert_eq!(hide(from), to);
        }
        assert_eq!(shown("NewPassword", "x"), HIDDEN);
        assert_eq!(shown("PasswordLastSet", "%%1794"), "%%1794");
        assert_eq!(shown("TokenElevationType", "1"), "1");
    }
}
