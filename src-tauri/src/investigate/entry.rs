// Emails and results from other tools are written in the same shape as a log entry, so the
// timeline, search, marks, indicators and the report work on them too.

use std::fmt::Write;
use std::fs;
use std::path::Path;

use super::report;

// The tools whose results can be added to a case. Password tools and Encrypt Files never can.
const SOURCES: [&str; 4] = [
    "Message Checker",
    "File Checker",
    "Integrity Watch",
    "Startup & Services",
];

// The most of one result that is kept.
const MOST_FIELDS: usize = 3000;
const MOST_CHARS: usize = 4000;

fn escaped(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\'', "&apos;")
}

// One entry. The time is in milliseconds since 1970.
pub fn write(source: &str, time: i64, fields: &[(String, String)]) -> String {
    let time = report::date(time)
        .replacen(' ', "T", 1)
        .replace(" UTC", "Z");
    let source = escaped(source);
    let mut data = String::new();
    for (name, value) in fields {
        let _ = write!(
            data,
            "<Data Name='{}'>{}</Data>",
            escaped(name),
            escaped(value)
        );
    }
    format!(
        "<Event><System><Provider Name='{source}'/><EventID>0</EventID><Level>0</Level>\
         <TimeCreated SystemTime='{time}'/><EventRecordID>1</EventRecordID>\
         <Channel>{source}</Channel><Computer></Computer></System>\
         <EventData>{data}</EventData></Event>"
    )
}

// What another tool showed, as an entry. The title says what it was about.
pub fn result(
    source: &str,
    title: &str,
    fields: Vec<(String, String)>,
    time: i64,
) -> Result<String, String> {
    if !SOURCES.contains(&source) {
        return Err("Results from that tool cannot be added to a case.".to_string());
    }
    let short = |text: &str| text.chars().take(MOST_CHARS).collect::<String>();
    let left_out = fields.len().saturating_sub(MOST_FIELDS);
    let mut kept = vec![("Title".to_string(), short(title))];
    kept.extend(
        fields
            .into_iter()
            .take(MOST_FIELDS)
            .filter(|(name, value)| !name.is_empty() && !value.is_empty())
            .map(|(name, value)| (short(&name), short(&value))),
    );
    if left_out > 0 {
        kept.push(("Left out".to_string(), format!("{left_out} more rows")));
    }
    Ok(write(source, time, &kept))
}

// Hands a saved result back to the case.
pub fn read(path: &Path, each: &mut dyn FnMut(&str) -> bool) -> Option<String> {
    match fs::read_to_string(path) {
        Ok(entry) => {
            each(&entry);
            None
        }
        Err(_) => Some("The saved result could not be read.".to_string()),
    }
}

// =========================
// Tests
// =========================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigate::event;

    #[test]
    fn a_result_becomes_one_entry() {
        let fields = vec![
            ("Name <&'>".to_string(), "<script>\n'a'".to_string()),
            ("Empty".to_string(), String::new()),
        ];
        let entry = result("File Checker", "a.exe · Dangerous", fields, 0).unwrap();
        let found = event::parse(&entry).unwrap();
        assert_eq!((found.code, found.provider.as_str()), (0, "File Checker"));
        assert_eq!(found.field(&["Name <&'>"]), "<script>\n'a'");
        assert_eq!(found.fields.len(), 2);
        assert_eq!(event::summary(&found), "File Checker: a.exe · Dangerous");
        let startup = result("Startup & Services", "x", Vec::new(), 0).unwrap();
        assert_eq!(
            event::parse(&startup).unwrap().provider,
            "Startup & Services"
        );
    }

    #[test]
    fn only_listed_tools_and_only_so_much() {
        assert!(result("Password Check", "x", Vec::new(), 0).is_err());
        let many = vec![("a".to_string(), "b".repeat(MOST_CHARS * 2)); MOST_FIELDS + 5];
        let entry = result("File Checker", "x", many, 0).unwrap();
        let found = event::parse(&entry).unwrap();
        assert_eq!(found.field(&["a"]).len(), MOST_CHARS);
        assert_eq!(found.field(&["Left out"]), "5 more rows");
    }
}
