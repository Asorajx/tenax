// Writes a case as one web page with no scripts, no links and nothing loaded from elsewhere.
// Everything from the case is written as plain text.

use std::fmt::Write;

use super::case::{Alerts, Case, Verification};
use super::event;

// An event the user marked, with what it recorded.
pub struct Marked {
    pub time: i64,
    pub code: u32,
    pub source: String,
    pub computer: String,
    pub summary: String,
    pub note: String,
    pub fields: Vec<(String, String)>,
}

pub struct Report {
    // Milliseconds since 1970.
    pub made: i64,
    pub case: Case,
    pub checked: Verification,
    pub alerts: Alerts,
    pub marked: Vec<Marked>,
}

// The year, month, day, hour, minute and second in UTC.
fn parts(milliseconds: i64) -> (i64, i64, i64, i64, i64, i64) {
    let seconds = milliseconds.div_euclid(1000);
    let (days, rest) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // Days are counted from March of year 0, so a leap day falls at the end of a year.
    let day = days + 719_468;
    let era = day.div_euclid(146_097);
    let of_era = day.rem_euclid(146_097);
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let month = (5 * of_year + 2) / 153;
    let date = of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year + era * 400 + i64::from(month <= 2);
    (year, month, date, rest / 3600, rest / 60 % 60, rest % 60)
}

pub fn date(milliseconds: i64) -> String {
    let (year, month, day, hour, minute, second) = parts(milliseconds);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

pub fn file_name(milliseconds: i64) -> String {
    let (year, month, day, hour, minute, second) = parts(milliseconds);
    format!("report-{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}.html")
}

// Text made safe to put in the page. Control and direction-changing characters are shown as codes,
// so a name cannot disguise itself.
fn text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\n' | '\t' => out.push(c),
            '\r' => {}
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => {
                let _ = write!(out, "[U+{:04X}]", c as u32);
            }
            c if c.is_control() => {
                let _ = write!(out, "[U+{:04X}]", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn row(out: &mut String, name: &str, value: &str) {
    let _ = write!(out, "<dt>{}</dt><dd>{}</dd>", text(name), text(value));
}

fn written(out: &mut String, title: &str, value: &str) {
    let value = if value.is_empty() {
        "None written."
    } else {
        value
    };
    let _ = write!(
        out,
        "<h2>{title}</h2><p class=\"written\">{}</p>",
        text(value)
    );
}

const STYLE: &str = "
body { font: 15px/1.5 'Segoe UI', sans-serif; max-width: 820px; margin: 24px auto; padding: 0 16px; color: #1d2125; }
h1 { font-size: 24px; margin: 0; } h2 { font-size: 18px; margin: 32px 0 8px; border-bottom: 1px solid #ccd2d8; }
h3 { font-size: 15px; margin: 20px 0 4px; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 2px 12px; margin: 4px 0; }
dt { color: #5c656e; } dd { margin: 0; overflow-wrap: anywhere; white-space: pre-wrap; }
.written { white-space: pre-wrap; overflow-wrap: anywhere; } .quiet { color: #5c656e; }
";

pub fn html(report: &Report) -> String {
    let case = &report.case;
    let mut out = String::new();
    let _ = write!(
        out,
        "<!doctype html><html lang=\"en-GB\"><head><meta charset=\"utf-8\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\
         <title>{0}</title><style>{STYLE}</style></head><body><h1>{0}</h1>\
         <p class=\"quiet\">Made {1} with Tenax {2}. All times are in UTC. Likely passwords are \
         hidden by common patterns, so some may still show.</p>",
        text(&case.name),
        date(report.made),
        env!("CARGO_PKG_VERSION"),
    );
    written(&mut out, "Conclusion", &case.conclusion);
    written(&mut out, "Notes", &case.notes);

    out.push_str("<h2>Marked events</h2><p class=\"quiet\">What the evidence says. A log can be wrong or incomplete, and an email's sender can write anything.</p>");
    if report.marked.is_empty() {
        out.push_str("<p>None marked.</p>");
    }
    for item in &report.marked {
        let _ = write!(out, "<h3>{}</h3><dl>", text(&item.summary));
        // Emails and tool results have no event number. An email's time is the sender's claim.
        if item.code == 0 {
            let label = if item.summary.starts_with("Email from ") {
                "Sender's date"
            } else {
                "Added to case"
            };
            row(&mut out, label, &date(item.time));
        } else {
            row(&mut out, "Time", &date(item.time));
            row(&mut out, "Event", &item.code.to_string());
        }
        row(&mut out, "Source", &item.source);
        if !item.computer.is_empty() {
            row(&mut out, "Computer", &item.computer);
        }
        if !item.note.is_empty() {
            row(&mut out, "Your note", &item.note);
        }
        for (name, value) in &item.fields {
            row(&mut out, name, &event::shown(name, value));
        }
        out.push_str("</dl>");
    }

    out.push_str("<h2>Alerts</h2><p class=\"quiet\">What fixed rules suggest is worth a look. An alert is not proof of an attack.</p>");
    if report.alerts.alerts.is_empty() {
        out.push_str("<p>No rule matched. That does not show nothing happened.</p>");
    }
    for alert in &report.alerts.alerts {
        let _ = write!(
            out,
            "<h3>{}: {}</h3><dl>",
            alert.severity,
            text(alert.title)
        );
        row(&mut out, "Matched", &event::hide(&alert.summary));
        row(&mut out, "First", &date(alert.first));
        row(&mut out, "Last", &date(alert.last));
        row(&mut out, "Events", &alert.count.to_string());
        row(&mut out, "Confidence", alert.confidence);
        row(&mut out, "Ordinary reasons", alert.ordinary);
        row(&mut out, "Your decision", &alert.status);
        if !alert.reason.is_empty() {
            row(&mut out, "Your reason", &alert.reason);
        }
        out.push_str("</dl>");
    }
    if !report.alerts.missed.is_empty() {
        out.push_str("<h3>Not checked</h3><dl>");
        for rule in &report.alerts.missed {
            row(&mut out, &format!("{} log", rule.log), rule.title);
        }
        out.push_str("</dl>");
    }
    if !report.alerts.indicators.is_empty() {
        out.push_str("<h3>Indicators looked for</h3><dl>");
        for indicator in &report.alerts.indicators {
            row(&mut out, &indicator.kind, &indicator.value);
        }
        out.push_str("</dl>");
    }

    out.push_str("<h2>Evidence</h2>");
    let problems = report.checked.problems();
    let _ = write!(
        out,
        "<p>Checked when this report was made: {}.</p>",
        if problems == 0 {
            "every copy and the history match the record".to_string()
        } else {
            format!("{problems} PROBLEM(S) FOUND. Something no longer matches its record")
        }
    );
    for item in &case.evidence {
        let state = report
            .checked
            .checked
            .iter()
            .find(|checked| checked.id == item.id)
            .map_or("not checked", |checked| checked.state);
        let _ = write!(out, "<h3>{}</h3><dl>", text(&item.name));
        row(&mut out, "Now", state);
        row(&mut out, "SHA-256", &item.sha256);
        row(&mut out, "Original file", &item.original);
        row(&mut out, "Added", &date(item.added * 1000));
        row(&mut out, "Added on", &item.computer);
        if !item.note.is_empty() {
            row(&mut out, "Where it came from", &item.note);
        }
        if let Some(events) = item.events {
            row(&mut out, "Events", &events.to_string());
        }
        if let (Some(first), Some(last)) = (item.first, item.last) {
            row(
                &mut out,
                "Covers",
                &format!("{} to {}", date(first), date(last)),
            );
        }
        if let Some(problem) = &item.problem {
            row(&mut out, "Incomplete", problem);
        }
        out.push_str("</dl>");
    }

    out.push_str("<h2>History</h2><dl>");
    for entry in case.history.iter().rev() {
        row(
            &mut out,
            &date(entry.time * 1000),
            &format!("{} · {}", entry.action, entry.detail),
        );
    }
    out.push_str("</dl>");
    if let Some(entry) = case.history.first() {
        let _ = write!(
            out,
            "<p>Latest history fingerprint: {}</p>",
            text(&entry.hash)
        );
    }
    out.push_str(
        "<p class=\"quiet\">Fingerprints show accidental or careless changes. Someone who can edit \
         the whole case could rewrite them. This is not a certified forensic report.</p></body></html>",
    );
    out
}

// =========================
// Tests
// =========================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_right() {
        assert_eq!(date(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(date(1_767_312_000_000), "2026-01-02 00:00:00 UTC");
        assert_eq!(date(951_868_799_000), "2000-02-29 23:59:59 UTC");
        assert_eq!(date(-1000), "1969-12-31 23:59:59 UTC");
        assert_eq!(file_name(0), "report-19700101-000000.html");
    }

    #[test]
    fn nothing_from_a_case_becomes_part_of_the_page() {
        let made = text("<img src=x onerror=a()> \"&' \u{202E}gpj.exe\u{0}");
        assert!(!made.contains('<') && !made.contains('"') && !made.contains('\u{202E}'));
        assert!(made.contains("[U+202E]") && made.contains("[U+0000]"));
    }
}
