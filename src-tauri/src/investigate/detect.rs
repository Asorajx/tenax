// The detection rules. Each one looks at events already read from the logs and says what is worth
// a look, why, and which events show it. Nothing here touches the database or decides that an
// attack happened.

use std::collections::BTreeMap;

use serde::Serialize;

use super::event::Event;

// The most events listed against one alert. The count still covers all of them.
pub const LISTED: usize = 100;

// Sign-ins that worked this soon after many failures are linked to them.
pub const AFTER_MINUTES: i64 = 10;

// The group of administrators on every Windows PC.
const ADMINISTRATORS: &str = "S-1-5-32-544";

pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    // How bad it would be if it is what it looks like.
    pub severity: &'static str,
    // How well the events support that.
    pub confidence: &'static str,
    // The log the rule reads.
    pub log: &'static str,
    pub why: &'static str,
    pub ordinary: &'static str,
    pub check: &'static str,
}

pub const RULES: [Rule; 11] = [
    Rule {
        id: "log-cleared",
        title: "A log was cleared",
        severity: "High",
        confidence: "High",
        log: "System or Security",
        why: "Clearing a log removes the record of what happened before.",
        ordinary: "An administrator tidying up, or a tool that resets logs after setup.",
        check: "Who cleared it, and whether they meant to.",
    },
    Rule {
        id: "failed-sign-ins",
        title: "Many failed sign-ins",
        severity: "Medium",
        confidence: "Medium",
        log: "Security",
        why: "Many failures in a short time can be someone guessing a password.",
        ordinary: "A saved password that is out of date, or a person who forgot theirs.",
        check: "Where the attempts came from and which account they were for.",
    },
    Rule {
        id: "sign-in-after-failures",
        title: "A sign-in worked after many failures",
        severity: "High",
        confidence: "Medium",
        log: "Security",
        why: "A guessed password would look like this.",
        ordinary: "The owner of the account finally typed the right password.",
        check: "Whether the person whose account it is signed in then, and from where.",
    },
    Rule {
        id: "account-created",
        title: "An account was created",
        severity: "Medium",
        confidence: "High",
        log: "Security",
        why: "A new account is one way to keep access to a PC.",
        ordinary: "Someone added a user, or a program made its own service account.",
        check: "Whether you know the account and who made it.",
    },
    Rule {
        id: "administrator-added",
        title: "Someone was made an administrator",
        severity: "High",
        confidence: "High",
        log: "Security",
        why: "An administrator can change anything on the PC.",
        ordinary: "A planned change to who manages the PC.",
        check: "Which account was added and who added it.",
    },
    Rule {
        id: "service-installed",
        title: "A service was installed",
        severity: "Low",
        confidence: "Low",
        log: "System or Security",
        why: "A service starts by itself, so unwanted programs sometimes install one.",
        ordinary: "Installing or updating software or a driver. This is very common.",
        check: "Whether the program's path and name belong to software you installed.",
    },
    Rule {
        id: "task-created",
        title: "A scheduled task was created",
        severity: "Low",
        confidence: "Low",
        log: "Security",
        why: "A scheduled task runs by itself, so it can keep a program coming back.",
        ordinary: "Software setting up its updater.",
        check: "What the task runs and who made it.",
    },
    Rule {
        id: "malware-found",
        title: "Defender found a threat",
        severity: "High",
        confidence: "High",
        log: "Microsoft Defender",
        why: "Microsoft Defender recognised something harmful or unwanted.",
        ordinary: "A false detection, or a test file.",
        check: "What Defender did with it, and how the file got there.",
    },
    Rule {
        id: "protection-off",
        title: "Real-time protection was turned off",
        severity: "High",
        confidence: "High",
        log: "Microsoft Defender",
        why: "Without it, files are not scanned as they arrive.",
        ordinary: "Turned off for a moment by the user, or replaced by other antivirus.",
        check: "Whether it was turned back on, and what ran in between.",
    },
    Rule {
        id: "script-downloads",
        title: "A script downloads or hides what it runs",
        severity: "Medium",
        confidence: "Low",
        log: "PowerShell",
        why: "Fetching or decoding text and then running it is a common way to bring in harm.",
        ordinary: "Installers and management tools do this too.",
        check: "Read the whole script and see where it downloads from.",
    },
    Rule {
        id: "indicator",
        title: "An indicator you added was found",
        severity: "Medium",
        confidence: "Medium",
        log: "any",
        why: "An event mentions a value you marked as worth watching for.",
        ordinary: "The value is common, or only part of a longer harmless one.",
        check: "Read the events and see whether it is the thing you meant.",
    },
];

#[derive(Serialize, Debug)]
pub struct Alert {
    // Stays the same each time the rules run, so a decision stays with its alert.
    pub key: String,
    pub rule: &'static str,
    pub title: &'static str,
    pub severity: &'static str,
    pub confidence: &'static str,
    pub why: &'static str,
    pub ordinary: &'static str,
    pub check: &'static str,
    // What matched.
    pub summary: String,
    pub first: i64,
    pub last: i64,
    pub count: usize,
    pub events: Vec<i64>,
    pub status: String,
    pub reason: String,
}

pub fn alert(rule: &str, group: &str, summary: String) -> Alert {
    let rule = RULES
        .iter()
        .find(|candidate| candidate.id == rule)
        .expect("every alert comes from a listed rule");
    Alert {
        key: format!("{}|{group}", rule.id),
        rule: rule.id,
        title: rule.title,
        severity: rule.severity,
        confidence: rule.confidence,
        why: rule.why,
        ordinary: rule.ordinary,
        check: rule.check,
        summary,
        first: i64::MAX,
        last: i64::MIN,
        count: 0,
        events: Vec::new(),
        status: "open".to_string(),
        reason: String::new(),
    }
}

impl Alert {
    fn add(&mut self, id: i64, time: i64) {
        self.first = self.first.min(time);
        self.last = self.last.max(time);
        self.count += 1;
        if self.events.len() < LISTED {
            self.events.push(id);
        }
    }
}

// An event with its number in the case.
pub struct Found {
    pub id: i64,
    pub event: Event,
}

// The event numbers the single-event and counting rules read.
pub const CODES: [u32; 11] = [
    104, 1102, 4625, 4697, 4698, 4720, 4732, 7045, 1116, 1117, 5001,
];
pub const SCRIPT: u32 = 4104;
pub const SIGNED_IN: u32 = 4624;

fn contains_any(text: &str, words: &[&str]) -> bool {
    words.iter().any(|word| text.contains(word))
}

// A script that both fetches or decodes something and runs text as code.
fn suspicious_script(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    if contains_any(&text, &["-encodedcommand ", " -enc "]) {
        return true;
    }
    let brings = [
        "downloadstring",
        "downloaddata",
        "invoke-webrequest",
        "invoke-restmethod",
        "iwr ",
        "frombase64string",
    ];
    let runs = ["invoke-expression", "iex ", "iex(", "|iex", "| iex"];
    contains_any(&text, &brings) && contains_any(&text, &runs)
}

// The rule an event belongs to, what groups it with others, and what to say about it.
fn single(event: &Event) -> Option<(&'static str, String, String)> {
    let get = |names: &[&str]| event.field(names).to_string();
    let security = event.provider == "Microsoft-Windows-Security-Auditing";
    let defender = event.provider == "Microsoft-Windows-Windows Defender";
    let cleared = event.provider == "Microsoft-Windows-Eventlog";
    match event.code {
        1102 if cleared => Some((
            "log-cleared",
            "Security".to_string(),
            format!("Security log, by {}", get(&["SubjectUserName"])),
        )),
        104 if cleared => {
            let channel = get(&["Channel"]);
            let by = get(&["SubjectUserName"]);
            Some((
                "log-cleared",
                channel.clone(),
                format!("{channel} log, by {by}"),
            ))
        }
        4720 if security => {
            let account = get(&["TargetUserName"]);
            Some(("account-created", account.clone(), account))
        }
        4732 if security && get(&["TargetSid"]) == ADMINISTRATORS => {
            let member = get(&["MemberName", "MemberSid"]);
            Some(("administrator-added", member.clone(), member))
        }
        7045 if event.provider == "Service Control Manager" => {
            let name = get(&["ServiceName"]);
            let summary = format!("{name} · {}", get(&["ImagePath"]));
            Some(("service-installed", name, summary))
        }
        4697 if security => {
            let name = get(&["ServiceName"]);
            let summary = format!("{name} · {}", get(&["ServiceFileName"]));
            Some(("service-installed", name, summary))
        }
        4698 if security => {
            let task = get(&["TaskName"]);
            Some(("task-created", task.clone(), task))
        }
        1116 | 1117 if defender => {
            let threat = get(&["Threat Name"]);
            let summary = format!("{threat} · {}", get(&["Path"]));
            Some(("malware-found", threat, summary))
        }
        5001 if defender => Some((
            "protection-off",
            String::new(),
            "Microsoft Defender".to_string(),
        )),
        SCRIPT if event.provider == "Microsoft-Windows-PowerShell" => {
            let script = event.field(&["ScriptBlockText"]);
            suspicious_script(script).then(|| {
                let line = script.lines().map(str::trim).find(|line| !line.is_empty());
                let line: String = line.unwrap_or_default().chars().take(160).collect();
                ("script-downloads", get(&["ScriptBlockId"]), line)
            })
        }
        _ => None,
    }
}

// The rules that look at one event at a time.
#[derive(Default)]
pub struct Singles(BTreeMap<String, Alert>);

impl Singles {
    pub fn see(&mut self, id: i64, event: &Event) {
        if let Some((rule, group, summary)) = single(event) {
            self.0
                .entry(format!("{rule}|{group}"))
                .or_insert_with(|| alert(rule, &group, summary))
                .add(id, event.time);
        }
    }

    pub fn alerts(self) -> impl Iterator<Item = Alert> {
        self.0.into_values()
    }
}

// Runs of at least `times` failed sign-ins for one account within `minutes`. The events must be
// in time order.
pub fn bursts(events: &[Found], times: usize, minutes: i64) -> Vec<(String, Alert)> {
    let mut accounts: BTreeMap<String, Vec<&Found>> = BTreeMap::new();
    for found in events {
        let event = &found.event;
        if event.code == 4625 && event.provider == "Microsoft-Windows-Security-Auditing" {
            let account = event.field(&["TargetUserName"]).to_lowercase();
            accounts.entry(account).or_default().push(found);
        }
    }
    let window = minutes * 60_000;
    let mut result = Vec::new();
    for (account, failures) in accounts {
        let mut start = 0;
        while start < failures.len() {
            let within = |from: usize| {
                let limit = failures[from].event.time + window;
                failures[from..]
                    .iter()
                    .take_while(|found| found.event.time <= limit)
                    .count()
            };
            if within(start) < times.max(1) {
                start += 1;
                continue;
            }
            // The run goes on for as long as each failure is close enough to the one before.
            let mut end = start + 1;
            while end < failures.len()
                && failures[end].event.time - failures[end - 1].event.time <= window
            {
                end += 1;
            }
            let first = failures[start];
            let address = first.event.field(&["IpAddress"]);
            let from = if address.is_empty() {
                String::new()
            } else {
                format!(" from {address}")
            };
            let summary = format!("{} failures for {account}{from}", end - start);
            let group = format!("{account}|{}", first.event.time);
            let mut found = alert("failed-sign-ins", &group, summary);
            for failure in &failures[start..end] {
                found.add(failure.id, failure.event.time);
            }
            result.push((account.clone(), found));
            start = end;
        }
    }
    result
}

// A sign-in that worked for the same account soon after a run of failures.
pub fn followed_by(account: &str, burst: &Alert, successes: &[Found]) -> Option<Alert> {
    let success = successes.iter().find(|found| {
        let event = &found.event;
        event.provider == "Microsoft-Windows-Security-Auditing"
            && event.field(&["TargetUserName"]).to_lowercase() == account
            && event.time >= burst.last
            && event.time <= burst.last + AFTER_MINUTES * 60_000
    })?;
    let summary = format!("{account} signed in after {} failures", burst.count);
    let mut found = alert(
        "sign-in-after-failures",
        &format!("{account}|{}", burst.first),
        summary,
    );
    // The success is listed first, so it is never dropped from a long list.
    found.add(success.id, success.event.time);
    for &id in &burst.events {
        found.add(id, burst.first);
    }
    found.count = burst.count + 1;
    Some(found)
}

// =========================
// Tests
// =========================

#[cfg(test)]
mod tests {
    use super::*;

    const SECURITY: &str = "Microsoft-Windows-Security-Auditing";

    fn found(id: i64, minute: i64, provider: &str, code: u32, fields: &[(&str, &str)]) -> Found {
        Found {
            id,
            event: Event {
                time: minute * 60_000,
                provider: provider.to_string(),
                code,
                fields: fields
                    .iter()
                    .map(|(name, value)| (name.to_string(), value.to_string()))
                    .collect(),
                ..Event::default()
            },
        }
    }

    // Source, event number, recorded fields, and the rule that should fire.
    type Case = (
        &'static str,
        u32,
        &'static [(&'static str, &'static str)],
        &'static str,
    );

    fn rules_of(events: &[Found]) -> Vec<&'static str> {
        let mut singles = Singles::default();
        events.iter().for_each(|f| singles.see(f.id, &f.event));
        singles.alerts().map(|alert| alert.rule).collect()
    }

    #[test]
    fn each_single_event_rule_fires_only_on_its_event() {
        let cases: [Case; 10] = [
            ("Microsoft-Windows-Eventlog", 1102, &[], "log-cleared"),
            (
                "Microsoft-Windows-Eventlog",
                104,
                &[("Channel", "System")],
                "log-cleared",
            ),
            (
                SECURITY,
                4720,
                &[("TargetUserName", "x")],
                "account-created",
            ),
            (
                SECURITY,
                4732,
                &[("TargetSid", ADMINISTRATORS)],
                "administrator-added",
            ),
            (
                "Service Control Manager",
                7045,
                &[("ServiceName", "x")],
                "service-installed",
            ),
            (SECURITY, 4698, &[("TaskName", "x")], "task-created"),
            (
                "Microsoft-Windows-Windows Defender",
                1116,
                &[],
                "malware-found",
            ),
            (
                "Microsoft-Windows-Windows Defender",
                5001,
                &[],
                "protection-off",
            ),
            (
                "Microsoft-Windows-PowerShell",
                4104,
                &[(
                    "ScriptBlockText",
                    "IEX (New-Object Net.WebClient).DownloadString('x')",
                )],
                "script-downloads",
            ),
            (SECURITY, 4697, &[("ServiceName", "x")], "service-installed"),
        ];
        for (provider, code, fields, rule) in cases {
            assert_eq!(rules_of(&[found(1, 0, provider, code, fields)]), [rule]);
            // The same number from another source means something else.
            assert!(rules_of(&[found(1, 0, "Other", code, fields)]).is_empty());
        }
        // Another group, and an ordinary script.
        let users = found(1, 0, SECURITY, 4732, &[("TargetSid", "S-1-5-32-545")]);
        let script = [(
            "ScriptBlockText",
            "Invoke-WebRequest https://example.com -OutFile a",
        )];
        let fetch = found(2, 0, "Microsoft-Windows-PowerShell", 4104, &script);
        assert!(rules_of(&[users, fetch]).is_empty());
    }

    #[test]
    fn the_same_thing_twice_is_one_alert() {
        let fields = [("ServiceName", "Updater"), ("ImagePath", "a.exe")];
        let mut singles = Singles::default();
        for (id, minute) in [(1, 0), (2, 50)] {
            let event = found(id, minute, "Service Control Manager", 7045, &fields);
            singles.see(event.id, &event.event);
        }
        let alerts: Vec<Alert> = singles.alerts().collect();
        assert_eq!(alerts.len(), 1);
        assert_eq!(
            (alerts[0].count, alerts[0].first, alerts[0].last),
            (2, 0, 3_000_000)
        );
    }

    #[test]
    fn failures_count_only_when_close_together() {
        let failure = |id, minute, account: &str| {
            found(id, minute, SECURITY, 4625, &[("TargetUserName", account)])
        };
        // Five spread over hours, then five within four minutes, for one account.
        let mut events: Vec<Found> = (0..5).map(|n| failure(n, n * 60, "Sam")).collect();
        events.extend((0..5).map(|n| failure(10 + n, 600 + n, "sam")));
        // Four for another account is not enough.
        events.extend((0..4).map(|n| failure(20 + n, 600 + n, "kim")));
        let runs = bursts(&events, 5, 5);
        assert_eq!(runs.len(), 1);
        let (account, run) = &runs[0];
        assert_eq!((account.as_str(), run.count), ("sam", 5));
        assert_eq!(run.events, [10, 11, 12, 13, 14]);

        let success = |minute, account: &str| {
            found(99, minute, SECURITY, 4624, &[("TargetUserName", account)])
        };
        let linked = followed_by(account, run, &[success(606, "SAM")]).unwrap();
        assert_eq!((linked.count, linked.events[0]), (6, 99));
        assert!(followed_by(account, run, &[success(700, "sam")]).is_none());
        assert!(followed_by(account, run, &[success(606, "kim")]).is_none());
        assert!(followed_by(account, run, &[success(599, "sam")]).is_none());
    }
}
