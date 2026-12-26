// Groups a snapshot by program and applies the warning rules. There is no Windows code here, so
// every case can be tested with made-up values. A warning means "check you know why", never that
// something is known to be malicious.

use std::collections::BTreeMap;
use std::net::IpAddr;

use super::{Endpoint, Process, Program, Protocol, Row, Signed, Snapshot};
use crate::finding::{Finding, Status, Verdict, count_of, detail};
use crate::ip_info::external::printable;

// Programs that run typed commands or scripts.
const SHELLS: [&str; 5] = [
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
];
// Folders where downloads and throwaway files land, in lower case.
const PASSING: [&str; 3] = [r"\appdata\local\temp\", r"\windows\temp\", r"\downloads\"];

fn state_name(state: u32) -> &'static str {
    match state {
        1 => "Closed",
        2 => "Listening",
        3 => "Connecting",
        4 => "Answering",
        5 => "Established",
        6 | 7 => "Closing",
        8 => "Close wait",
        9 => "Closing",
        10 => "Last acknowledgement",
        11 => "Time wait",
        12 => "Removing",
        _ => "Unknown",
    }
}

fn usual(protocol: Protocol, port: u16) -> Option<&'static str> {
    Some(match (protocol, port) {
        (Protocol::Tcp, 21) => "FTP file transfer",
        (Protocol::Tcp, 22) => "SSH remote sign-in",
        (Protocol::Tcp, 23) => "Telnet, which is not encrypted",
        (Protocol::Tcp, 25) => "Sending email",
        (_, 53) => "DNS",
        (Protocol::Udp, 67 | 68) => "DHCP address setup",
        (Protocol::Tcp, 80) => "Web (HTTP)",
        (Protocol::Udp, 123) => "Time",
        (Protocol::Tcp, 135) => "Windows remote procedure calls",
        (_, 137..=139) => "Windows network names and sharing",
        (Protocol::Tcp, 143) => "Email (IMAP)",
        (_, 443) => "Encrypted web (HTTPS)",
        (Protocol::Tcp, 445) => "Windows file sharing",
        (Protocol::Udp, 500 | 4500) => "VPN (IPsec)",
        (Protocol::Tcp, 1433) => "SQL Server",
        (Protocol::Udp, 1900) => "Finding devices (SSDP)",
        (Protocol::Tcp, 3306) => "MySQL",
        (_, 3389) => "Remote Desktop",
        (Protocol::Udp, 5353) => "Finding devices (mDNS)",
        (Protocol::Udp, 5355) => "Local name lookup (LLMNR)",
        (Protocol::Tcp, 5432) => "PostgreSQL",
        (Protocol::Tcp, 5985 | 5986) => "Windows remote management",
        (Protocol::Tcp, 7680) => "Windows Update sharing",
        (Protocol::Tcp, 8080) => "Web, alternative port",
        _ => return None,
    })
}

fn loopback(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

fn waiting(endpoint: &Endpoint) -> bool {
    endpoint.remote.is_none()
}

// Whether the socket has to do with another computer, or could.
fn outward(endpoint: &Endpoint) -> bool {
    match endpoint.remote {
        // 3 is connecting and 5 is established.
        Some((remote, _)) => {
            !loopback(remote) && !remote.is_unspecified() && matches!(endpoint.state, 3 | 5)
        }
        None => !loopback(endpoint.local),
    }
}

fn row(endpoint: &Endpoint) -> Row {
    let reach = waiting(endpoint).then(|| {
        if loopback(endpoint.local) {
            "This PC only"
        } else if endpoint.local.is_unspecified() {
            "All interfaces"
        } else {
            "One interface"
        }
        .to_string()
    });
    let remote = endpoint.remote.filter(|(ip, _)| !ip.is_unspecified());
    Row {
        protocol: endpoint.protocol,
        local: endpoint.local.to_string(),
        local_port: endpoint.local_port,
        remote: remote.map(|(ip, _)| ip.to_string()),
        remote_port: remote.map(|(_, port)| port),
        state: match endpoint.protocol {
            Protocol::Tcp => state_name(endpoint.state).to_string(),
            Protocol::Udp => String::new(),
        },
        reach,
        // A waiting port is named by its own number, a connection by the one at the other end.
        usual: usual(
            endpoint.protocol,
            remote.map_or(endpoint.local_port, |(_, port)| port),
        )
        .map(str::to_string),
        lookup: remote.is_some_and(|(ip, _)| !loopback(ip)),
    }
}

fn signature_words(signature: &Signed) -> (&'static str, String) {
    match signature {
        Signed::Valid(Some(name)) => ("signed", format!("Signed by {}", printable(name, 80))),
        Signed::Valid(None) => ("signed", "Signed, publisher name not available".to_string()),
        Signed::Windows => ("windows", "Listed by Windows".to_string()),
        Signed::Unsigned => ("unsigned", "Not signed".to_string()),
        Signed::Invalid(reason) => ("invalid", format!("Signature not valid: {reason}")),
        Signed::Unavailable(reason) => ("unavailable", format!("Signature unavailable: {reason}")),
    }
}

// Why a program is worth checking, if it is.
fn warnings(process: &Process, sockets: &[&Endpoint]) -> Vec<(&'static str, &'static str)> {
    let mut found = Vec::new();
    let reaching = sockets
        .iter()
        .any(|e| e.protocol == Protocol::Tcp && outward(e));
    if !reaching {
        return found;
    }
    let name = process.name.as_deref().unwrap_or_default().to_lowercase();
    if SHELLS.contains(&name.as_str()) {
        found.push((
            "A command shell is using the network",
            "Attackers use a shell to control a PC from elsewhere. Scripts, installers, developer tools and administrators also do this.",
        ));
    }
    let path = process.path.as_deref().unwrap_or_default().to_lowercase();
    if PASSING.iter().any(|folder| path.contains(folder))
        && matches!(process.signature, Signed::Unsigned | Signed::Invalid(_))
    {
        found.push((
            "Unsigned program in a temporary or downloads folder",
            "Malware often runs from these folders. So do some installers, updaters, portable tools and programs you built yourself.",
        ));
    }
    found
}

fn warning_card(index: usize, program: &Program, what: &str, why: &str) -> Finding {
    let mut details = vec![detail("Signature", &program.publisher)];
    if let Some(path) = &program.path {
        details.push(detail("Location", printable(path, 200)));
    }
    let pids: Vec<String> = program.pids.iter().map(u32::to_string).collect();
    details.push(detail("Process ID", pids.join(", ")));
    Finding {
        id: format!("warning-{index}"),
        status: Status::Warning,
        title: program.name.clone(),
        summary: what.to_string(),
        checked: "I compared each program's sockets, location and signature.".to_string(),
        why: why.to_string(),
        action: Some(
            "Check you know why it is running. If you do not, close it and scan this PC."
                .to_string(),
        ),
        details,
        note: Some(format!(
            "{why} This alone does not show that it is malicious."
        )),
        urls: Vec::new(),
        steps: Vec::new(),
    }
}

pub fn build(snapshot: &Snapshot) -> (Verdict, Vec<Finding>, Vec<Program>) {
    // Processes of one program are shown together. A service host is kept apart, since each one
    // holds different services.
    let mut groups: BTreeMap<String, Vec<&Process>> = BTreeMap::new();
    for process in &snapshot.processes {
        let key = if !process.services.is_empty() || process.name.is_none() {
            format!("{}#{}", process.pid, process.name.as_deref().unwrap_or(""))
        } else {
            format!(
                "{}|{}",
                process.name.as_deref().unwrap_or_default(),
                process.path.as_deref().unwrap_or_default()
            )
        };
        groups.entry(key.to_lowercase()).or_default().push(process);
    }

    let mut programs = Vec::new();
    let mut findings = Vec::new();
    for (key, processes) in groups {
        let mut pids: Vec<u32> = processes.iter().map(|p| p.pid).collect();
        pids.sort_unstable();
        let mut sockets: Vec<&Endpoint> = snapshot
            .endpoints
            .iter()
            .filter(|e| pids.contains(&e.pid))
            .collect();
        sockets.sort_by_key(|e| (e.protocol == Protocol::Udp, e.local_port, e.local, e.remote));
        let first = processes[0];
        let (signature, publisher) = signature_words(&first.signature);
        let name = match (first.pid, &first.name) {
            (0, _) => "Closing connections".to_string(),
            (4, _) => "System (Windows)".to_string(),
            (_, Some(name)) => name.clone(),
            (pid, None) => format!("Process {pid}, which had ended"),
        };
        let mut program = Program {
            key,
            name,
            pids,
            path: first.path.clone(),
            signature,
            publisher,
            services: first.services.clone(),
            warned: false,
            listening: sockets
                .iter()
                .filter(|e| waiting(e))
                .map(|e| row(e))
                .collect(),
            connected: sockets
                .iter()
                .filter(|e| !waiting(e))
                .map(|e| row(e))
                .collect(),
        };
        for (what, why) in warnings(first, &sockets) {
            program.warned = true;
            findings.push(warning_card(findings.len(), &program, what, why));
        }
        programs.push(program);
    }
    // Closing connections belong to no program, so they go last.
    programs.sort_by_key(|p| (!p.warned, p.pids[0] == 0, p.name.to_lowercase()));

    let warned = findings.len();
    // UDP has no connections: its endpoints are only ports a program holds.
    let count = |test: fn(&Endpoint) -> bool| snapshot.endpoints.iter().filter(|e| test(e)).count();
    let listening = count(|e| e.protocol == Protocol::Tcp && waiting(e));
    let udp = count(|e| e.protocol == Protocol::Udp);
    let connected = count(|e| !waiting(e));
    let established = count(|e| !waiting(e) && e.state == 5);
    let mut details = vec![
        detail("Programs", programs.len().to_string()),
        detail("TCP listening", listening.to_string()),
        detail("UDP endpoints", udp.to_string()),
        detail("TCP connections", connected.to_string()),
        detail("Of those, established", established.to_string()),
    ];
    if !snapshot.missing.is_empty() {
        details.push(detail("Could not be read", snapshot.missing.join(", ")));
    }
    findings.push(Finding {
        id: "snapshot".to_string(),
        status: if snapshot.missing.is_empty() {
            Status::Info
        } else {
            Status::Limited
        },
        title: "This snapshot".to_string(),
        summary: format!(
            "{}, {}",
            count_of(programs.len(), "program"),
            count_of(connected, "TCP connection")
        ),
        checked: "I read the TCP and UDP tables and the programs holding them.".to_string(),
        why: "It is one moment in time, so short connections can be missed.".to_string(),
        action: None,
        details,
        note: Some(
            "It is one moment in time, so short connections can be missed. The firewall may still block a listening port, and signatures are checked offline, so a withdrawn certificate is not noticed."
                .to_string(),
        ),
        urls: Vec::new(),
        steps: Vec::new(),
    });

    let (status, headline, words) = if warned > 0 {
        (
            Status::Warning,
            "Something here is worth a look.",
            "A warning means check you know why. It does not show that this PC is infected.",
        )
    } else if !snapshot.missing.is_empty() {
        (
            Status::Limited,
            "Some connections could not be read.",
            "No warning signs were seen in the rest.",
        )
    } else {
        (
            Status::Info,
            "No warning signs in this snapshot.",
            "That does not show that every program is safe.",
        )
    };
    let verdict = Verdict {
        status,
        headline: headline.to_string(),
        detail: words.to_string(),
    };
    (verdict, findings, programs)
}
