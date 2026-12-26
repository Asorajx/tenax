// My Network: how this PC is connected, which devices it has talked to, and whether anything
// looks altered. It only reads what Windows already holds, so nothing is sent and it works with
// network access off. Nothing read here is saved.
//
// reader.rs    asks Windows for the raw values
// findings.rs  turns them into cards and a device list, with no Windows code in it

mod findings;
#[cfg(windows)]
mod reader;

#[cfg(test)]
mod tests;

use std::net::IpAddr;

use serde::Serialize;

use crate::finding::{Finding, Verdict};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Wired,
    Wifi,
    Vpn,
    Other,
}

#[derive(Clone, Debug)]
pub struct Adapter {
    pub name: String,
    pub kind: Kind,
    // Windows numbers IPv4 and IPv6 on a connection separately.
    pub index_v4: u32,
    pub index_v6: u32,
    pub mac: Option<[u8; 6]>,
    // Each address with the length of its network part.
    pub addresses: Vec<(IpAddr, u8)>,
    pub gateways: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    pub dhcp_server: Option<IpAddr>,
    // The lower the number, the sooner Windows uses the connection.
    pub metric: u32,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Seen {
    Recently,
    Earlier,
    // Entered by hand or by Windows itself, so it does not expire.
    Fixed,
}

#[derive(Clone, Debug)]
pub struct Neighbour {
    pub index: u32,
    pub ip: IpAddr,
    pub mac: [u8; 6],
    pub seen: Seen,
}

#[derive(Clone, Debug)]
pub enum Wifi {
    NotConnected,
    // Windows only gives these details to apps allowed to see this PC's location.
    NeedsLocation,
    // The numbers are the ones Windows uses for how the network is secured.
    Connected {
        name: String,
        auth: i32,
        cipher: i32,
    },
    Failed(String),
}

#[derive(Clone, Debug, Default)]
pub struct Proxy {
    pub server: Option<String>,
    // The address of a script that picks a proxy.
    pub script: Option<String>,
}

pub struct Facts {
    pub adapters: Result<Vec<Adapter>, String>,
    pub neighbours: Result<Vec<Neighbour>, String>,
    pub wifi: Wifi,
    pub proxy: Result<Proxy, String>,
    pub hosts: Result<String, String>,
}

#[derive(Debug, Serialize)]
pub struct Device {
    pub label: String,
    pub addresses: Vec<String>,
    pub mac: String,
    pub connection: String,
    pub seen: String,
    // A made-up hardware address, as phones use to avoid being followed.
    pub private: bool,
    pub router: bool,
    pub this_pc: bool,
    // On the connection that reaches the internet.
    pub main: bool,
}

#[derive(Serialize)]
pub struct NetworkReport {
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub devices: Vec<Device>,
    pub public_dns: Vec<String>,
}

// Called from the interface with invoke("check_my_network").
#[cfg(windows)]
#[tauri::command]
pub async fn check_my_network() -> Result<NetworkReport, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let (facts, steps) = reader::read();
        let (verdict, mut findings, devices) = findings::build(&facts);
        if let Some(first) = findings.first_mut() {
            first.steps = steps;
        }
        NetworkReport {
            verdict,
            findings,
            devices,
            public_dns: findings::public_dns(&facts),
        }
    })
    .await
    .map_err(|_| "Tenax could not read the network settings.".to_string())
}

#[cfg(not(windows))]
#[tauri::command]
pub async fn check_my_network() -> Result<NetworkReport, String> {
    Err("My Network only runs on Windows.".to_string())
}
