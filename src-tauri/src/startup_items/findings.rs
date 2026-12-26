// Turns what was read into items and warnings. No Windows code, so it can be tested.

use super::{Item, Kind, Raw};
use crate::finding::{Finding, Status, Verdict, count_of, detail};

// Splits a command line into the program and what follows it.
pub fn split_command(command: &str) -> (&str, &str) {
    let command = command.trim();
    if let Some(rest) = command.strip_prefix('"') {
        return rest.split_once('"').unwrap_or((rest, ""));
    }
    // Without quotes, the program ends at its extension, even if the path has spaces.
    let lower = command.to_ascii_lowercase();
    for extension in [".exe", ".com", ".bat", ".cmd", ".scr", ".sys"] {
        for (at, _) in lower.match_indices(extension) {
            let end = at + extension.len();
            if lower[end..].starts_with([' ', '\t']) || end == lower.len() {
                return (&command[..end], &command[end..]);
            }
        }
    }
    command.split_once(' ').unwrap_or((command, ""))
}

// Whether Windows could read an unquoted command as a different program, such as C:\Program.exe.
pub fn is_unquoted(command: &str) -> bool {
    !command.trim().starts_with('"') && split_command(command).0.contains(' ')
}

// Whether the folder is one any program run by the user can write to without asking.
fn in_user_folder(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    [
        r"\appdata\",
        r"\temp\",
        r"\users\public\",
        r"\programdata\",
        r"\downloads\",
    ]
    .iter()
    .any(|part| path.contains(part))
}

// Script hosts are signed by Windows, so what they are told to do matters.
fn suspicious_arguments(path: &str, arguments: &str) -> bool {
    let name = path
        .rsplit('\\')
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();
    let host = [
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
    ];
    if !host.contains(&name.as_str()) {
        return false;
    }
    let arguments = arguments.to_ascii_lowercase();
    let encoded = arguments
        .split_whitespace()
        .any(|part| part.starts_with("-e") && "-encodedcommand".starts_with(part));
    encoded || arguments.contains("http://") || arguments.contains("https://")
}

// What is worth saying about one item, and how serious it is.
fn judge(raw: &Raw) -> Vec<(Status, String)> {
    let mut notes = Vec::new();
    let path = raw.path.as_deref().unwrap_or_default();
    let elevated = ["localsystem", "system", "s-1-5-18", r"nt authority\system"]
        .contains(&raw.runs_as.to_ascii_lowercase().as_str());

    if !raw.writers.is_empty() {
        let status = if elevated {
            Status::Risk
        } else {
            Status::Warning
        };
        notes.push((
            status,
            format!(
                "{} can replace or add files to this program",
                raw.writers.join(", ")
            ),
        ));
    }
    if raw.unquoted {
        notes.push((Status::Info, "Path has spaces and no quotes".to_string()));
    }
    if raw.signature == "invalid" {
        notes.push((
            Status::Warning,
            "Its signature does not check out".to_string(),
        ));
    } else if raw.signature == "unsigned" && in_user_folder(path) {
        notes.push((
            Status::Warning,
            "Unsigned, in a folder programs can freely write to".to_string(),
        ));
    }
    if suspicious_arguments(path, &raw.arguments) {
        notes.push((
            Status::Warning,
            "Runs a hidden or downloaded script".to_string(),
        ));
    }
    if raw.missing {
        notes.push((Status::Info, "Its program file was not found".to_string()));
    }
    notes
}

fn kind_word(kind: Kind) -> &'static str {
    match kind {
        Kind::Startup => "Startup entry",
        Kind::Service => "Service",
        Kind::Task => "Scheduled task",
    }
}

pub fn build(found: &[Raw], missing: &[String]) -> (Verdict, Vec<Finding>, Vec<Item>) {
    let mut items = Vec::new();
    let mut findings = Vec::new();
    for raw in found {
        let notes = judge(raw);
        // Something switched off cannot run, so it is noted but never warned about.
        let worst = notes
            .iter()
            .map(|(status, _)| *status)
            .min()
            .filter(|status| *status < Status::Info && raw.enabled);
        if let Some(status) = worst {
            findings.push(Finding {
                id: format!("item-{}", items.len()),
                status,
                title: format!("{}: {}", kind_word(raw.kind), raw.name),
                summary: notes[0].1.clone(),
                checked: "I read how it is set to run, its signature and who may change its file."
                    .to_string(),
                why: "Programs that start by themselves are where malware likes to stay, and one \
                      that others can replace hands them its rights."
                    .to_string(),
                action: Some(
                    "If you do not recognise it, search for its name, then turn it off or \
                     uninstall what installed it. A warning is not proof of harm."
                        .to_string(),
                ),
                details: notes
                    .iter()
                    .map(|(_, note)| detail("Found", note.clone()))
                    .chain(raw.path.iter().map(|path| detail("Program", path.clone())))
                    .collect(),
                steps: Vec::new(),
                urls: Vec::new(),
                note: None,
            });
        }
        items.push(Item {
            kind: raw.kind,
            name: raw.name.clone(),
            path: raw.path.clone(),
            when: raw.when.clone(),
            runs_as: raw.runs_as.clone(),
            enabled: raw.enabled,
            signature: raw.signature,
            publisher: raw.publisher.clone(),
            notes: notes.into_iter().map(|(_, note)| note).collect(),
            warned: worst.is_some(),
        });
    }
    findings.sort_by_key(|finding| finding.status);
    let warned = findings.len();
    items.sort_by_key(|item| (!item.warned, item.name.to_lowercase()));

    let count = |kind| found.iter().filter(|raw| raw.kind == kind).count();
    let status = findings.first().map_or(
        if missing.is_empty() {
            Status::Info
        } else {
            Status::Limited
        },
        |finding| finding.status,
    );
    let headline = if warned > 0 {
        format!("{} to look at", count_of(warned, "item"))
    } else {
        "Nothing stood out".to_string()
    };
    let mut details = vec![
        detail("Startup entries", count(Kind::Startup).to_string()),
        detail(
            "Services that start by themselves",
            count(Kind::Service).to_string(),
        ),
        detail("Scheduled tasks", count(Kind::Task).to_string()),
    ];
    details.extend(
        missing
            .iter()
            .map(|list| detail("Could not read", list.clone())),
    );
    findings.push(Finding {
        id: "startup-read".to_string(),
        status: if missing.is_empty() {
            Status::Info
        } else {
            Status::Limited
        },
        title: "What was read".to_string(),
        summary: count_of(found.len(), "item"),
        checked: "I listed the Run keys and Startup folders, services set to start \
                  automatically, and scheduled tasks that run a program."
            .to_string(),
        why: "Knowing what runs by itself makes something new or odd easier to spot.".to_string(),
        action: None,
        details,
        steps: Vec::new(),
        urls: Vec::new(),
        note: Some(
            "This is not a malware scan. Drivers, browser extensions, the files that shared \
             service hosts load and other places something can hide are not listed, and tasks \
             only an administrator can see are left out."
                .to_string(),
        ),
    });
    (
        Verdict {
            status,
            headline,
            detail: String::new(),
        },
        findings,
        items,
    )
}

// =========================
// Tests
// =========================

#[cfg(test)]
mod tests {
    use super::*;

    fn item(kind: Kind) -> Raw {
        Raw {
            kind,
            name: "Example".to_string(),
            path: Some(r"C:\Program Files\Example\example.exe".to_string()),
            arguments: String::new(),
            when: String::new(),
            runs_as: "LocalSystem".to_string(),
            enabled: true,
            signature: "signed",
            publisher: "Example Co".to_string(),
            missing: false,
            unquoted: false,
            writers: Vec::new(),
        }
    }

    fn status(raw: Raw) -> Status {
        build(&[raw], &[]).0.status
    }

    #[test]
    fn commands_split_into_program_and_arguments() {
        assert_eq!(
            split_command(r#""C:\A B\a.exe" -x"#),
            (r"C:\A B\a.exe", " -x")
        );
        assert_eq!(split_command(r"C:\A B\a.exe -x"), (r"C:\A B\a.exe", " -x"));
        assert_eq!(
            split_command(r"C:\x.exe.old\b.exe"),
            (r"C:\x.exe.old\b.exe", "")
        );
        assert_eq!(
            split_command("rundll32 shell32.dll,Run"),
            ("rundll32", "shell32.dll,Run")
        );
    }

    #[test]
    fn only_unquoted_paths_with_spaces_count() {
        assert!(is_unquoted(r"C:\Program Files\a.exe"));
        assert!(!is_unquoted(r#""C:\Program Files\a.exe""#));
        assert!(!is_unquoted(r"C:\Windows\a.exe -k name"));
    }

    #[test]
    fn a_signed_program_in_place_is_not_warned_about() {
        assert_eq!(status(item(Kind::Service)), Status::Info);
    }

    #[test]
    fn a_replaceable_program_is_worse_when_it_runs_as_system() {
        let mut raw = item(Kind::Service);
        raw.writers = vec!["Users".to_string()];
        assert_eq!(status(raw.clone()), Status::Risk);
        raw.runs_as = String::new();
        assert_eq!(status(raw.clone()), Status::Warning);
        raw.enabled = false;
        assert_eq!(status(raw), Status::Info);
    }

    #[test]
    fn unsigned_only_warns_in_a_freely_writable_folder() {
        let mut raw = item(Kind::Startup);
        raw.signature = "unsigned";
        assert_eq!(status(raw.clone()), Status::Info);
        raw.path = Some(r"C:\Users\a\AppData\Roaming\x.exe".to_string());
        assert_eq!(status(raw), Status::Warning);
    }

    #[test]
    fn encoded_or_downloading_scripts_are_warned_about() {
        let mut raw = item(Kind::Task);
        raw.path = Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string());
        raw.arguments = "-NoProfile -enc SQBFAFgA".to_string();
        assert_eq!(status(raw.clone()), Status::Warning);
        raw.arguments = "-ExecutionPolicy Bypass -File C:\\a.ps1".to_string();
        assert_eq!(status(raw), Status::Info);
    }

    #[test]
    fn a_list_that_could_not_be_read_is_not_called_clear() {
        let (verdict, _, _) = build(&[], &["Scheduled tasks".to_string()]);
        assert_eq!(verdict.status, Status::Limited);
    }
}
