// Startup & Services: what runs by itself on this PC, who signed it, and weak spots that would let
// one user run code as another. It only reads, changes nothing and sends nothing.
//
// reader.rs    lists startup entries, services and scheduled tasks
// findings.rs  applies the warning rules, with no Windows code in it

mod findings;
#[cfg(windows)]
mod reader;

use serde::Serialize;

use crate::finding::{Finding, Verdict};

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Startup,
    Service,
    Task,
}

// One thing that runs by itself, as it was read.
#[derive(Clone, Debug)]
pub struct Raw {
    pub kind: Kind,
    pub name: String,
    // The full path of the program, when it could be worked out.
    pub path: Option<String>,
    // What comes after the program. It is only searched, never shown.
    pub arguments: String,
    // When it runs, such as "At sign-in".
    pub when: String,
    // The account a service or task runs as.
    pub runs_as: String,
    pub enabled: bool,
    pub signature: &'static str,
    pub publisher: String,
    pub missing: bool,
    // A service path with spaces and no quotes around it.
    pub unquoted: bool,
    // The broad groups that could replace the program or add files beside it.
    pub writers: Vec<String>,
}

#[derive(Serialize, Debug)]
pub struct Item {
    pub kind: Kind,
    pub name: String,
    pub path: Option<String>,
    pub when: String,
    pub runs_as: String,
    pub enabled: bool,
    pub signature: &'static str,
    pub publisher: String,
    pub notes: Vec<String>,
    pub warned: bool,
}

#[derive(Serialize)]
pub struct StartupReport {
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub items: Vec<Item>,
}

// Called from the interface with invoke("check_startup").
#[cfg(windows)]
#[tauri::command]
pub async fn check_startup() -> Result<StartupReport, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let (found, missing, steps) = reader::read();
        let (verdict, mut findings, items) = findings::build(&found, &missing);
        if let Some(last) = findings.last_mut() {
            last.steps = steps;
        }
        StartupReport {
            verdict,
            findings,
            items,
        }
    })
    .await
    .map_err(|_| "Tenax could not read what runs at start-up.".to_string())
}

#[cfg(not(windows))]
#[tauri::command]
pub async fn check_startup() -> Result<StartupReport, String> {
    Err("Startup & Services only runs on Windows.".to_string())
}

// =========================
// Tests
// =========================

// Reads this PC and prints only counts and what was warned about.
// Run with: cargo test startup_items -- --ignored --nocapture
#[cfg(all(test, windows))]
mod tests {
    #[test]
    #[ignore]
    fn print_real_counts() {
        let started = std::time::Instant::now();
        let (found, missing, _) = super::reader::read();
        let (verdict, findings, items) = super::findings::build(&found, &missing);
        println!(
            "{} in {:?}; missing {missing:?}",
            verdict.headline,
            started.elapsed()
        );
        for finding in &findings {
            println!(
                "{:?} | {} | {}",
                finding.status, finding.title, finding.summary
            );
        }
        for signature in ["signed", "windows", "unsigned", "invalid", "unavailable"] {
            let count = items
                .iter()
                .filter(|item| item.signature == signature)
                .count();
            println!("{signature}: {count}");
        }
        println!(
            "unresolved: {}",
            items.iter().filter(|item| item.path.is_none()).count()
        );
        println!(
            "file not found: {}",
            found.iter().filter(|raw| raw.missing).count()
        );
    }
}
