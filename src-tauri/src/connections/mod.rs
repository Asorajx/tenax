// Connections: which programs on this PC are waiting for others to connect, and what they are
// connected to now. It only reads what Windows already holds, changes nothing, sends nothing and
// saves nothing, so it works with network access off.
//
// The snapshot is taken apart from how it is judged and shown, so snapshots can later be compared.
//
// reader.rs    takes the snapshot, including who signed each program
// findings.rs  groups it and applies the warning rules, with no Windows code in it

mod findings;
#[cfg(windows)]
pub(crate) mod reader;

#[cfg(test)]
mod tests;

use std::net::IpAddr;

use serde::Serialize;

use crate::finding::{Finding, Verdict};

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Protocol {
    Tcp,
    Udp,
}

// One socket Windows lists. A UDP one has no other end and no state.
#[derive(Clone, Debug)]
pub struct Endpoint {
    pub protocol: Protocol,
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: Option<(IpAddr, u16)>,
    // The number Windows uses for a TCP state.
    pub state: u32,
    pub pid: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Signed {
    // Valid, with the publisher's name when there is one.
    Valid(Option<String>),
    // Listed in one of Windows' own signed catalogs.
    Windows,
    Unsigned,
    Invalid(String),
    Unavailable(String),
}

#[derive(Clone, Debug)]
pub struct Process {
    pub pid: u32,
    pub name: Option<String>,
    pub path: Option<String>,
    pub services: Vec<String>,
    pub signature: Signed,
}

#[derive(Default)]
pub struct Snapshot {
    pub endpoints: Vec<Endpoint>,
    pub processes: Vec<Process>,
    // The lists Windows would not give, such as "IPv6 UDP".
    pub missing: Vec<String>,
}

#[derive(Serialize, Debug)]
pub struct Row {
    pub protocol: Protocol,
    pub local: String,
    pub local_port: u16,
    pub remote: Option<String>,
    pub remote_port: Option<u16>,
    // Empty for UDP.
    pub state: String,
    // Who could reach a waiting socket, going by the address it is bound to.
    pub reach: Option<String>,
    // What the port is usually for.
    pub usual: Option<String>,
    // Whether the other end is an address IP Information can say something about.
    pub lookup: bool,
}

#[derive(Serialize, Debug)]
pub struct Program {
    pub key: String,
    pub name: String,
    pub pids: Vec<u32>,
    pub path: Option<String>,
    // signed, windows, unsigned, invalid or unavailable.
    pub signature: &'static str,
    pub publisher: String,
    pub services: Vec<String>,
    pub warned: bool,
    pub listening: Vec<Row>,
    pub connected: Vec<Row>,
}

#[derive(Serialize)]
pub struct ConnectionReport {
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub programs: Vec<Program>,
}

// Called from the interface with invoke("check_connections").
#[cfg(windows)]
#[tauri::command]
pub async fn check_connections() -> Result<ConnectionReport, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let (snapshot, steps) = reader::snapshot();
        let (verdict, mut findings, programs) = findings::build(&snapshot);
        if let Some(last) = findings.last_mut() {
            last.steps = steps;
        }
        ConnectionReport {
            verdict,
            findings,
            programs,
        }
    })
    .await
    .map_err(|_| "Tenax could not read the connections.".to_string())
}

#[cfg(not(windows))]
#[tauri::command]
pub async fn check_connections() -> Result<ConnectionReport, String> {
    Err("Connections only runs on Windows.".to_string())
}
