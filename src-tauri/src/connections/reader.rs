// Takes a snapshot of this PC's sockets and the programs that hold them. Every call only reads.
// No admin rights are needed, and Windows simply keeps some details back without them.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Instant;

use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::Storage::FileSystem::GetDriveTypeW;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE,
    SERVICE_WIN32,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::{PCWSTR, PWSTR};

use super::{Endpoint, Process, Protocol, Signed, Snapshot};
use crate::file_check::windows::{Signature, signature};
use crate::finding::{Step, count_of};
use crate::ip_info::external::printable;

pub fn snapshot() -> (Snapshot, Vec<Step>) {
    let mut steps = Vec::new();
    let mut taken = Snapshot::default();

    let started = Instant::now();
    endpoints(&mut taken);
    steps.push(Step {
        ok: taken.missing.is_empty(),
        ..Step::new(
            "Read the TCP and UDP tables",
            "Read which sockets are open and who holds them",
            "GetExtendedTcpTable and GetExtendedUdpTable",
            count_of(taken.endpoints.len(), "socket"),
            started,
        )
    });

    let started = Instant::now();
    let pids: HashSet<u32> = taken.endpoints.iter().map(|e| e.pid).collect();
    let names = names();
    let services = services();
    let paths: HashMap<u32, String> = pids
        .iter()
        .filter_map(|&pid| Some((pid, path(pid)?)))
        .collect();
    steps.push(Step::new(
        "Read the programs that hold them",
        "Read each program's name, location and services",
        "Process snapshot, QueryFullProcessImageNameW and the service list",
        format!(
            "{}, {} with a location",
            count_of(pids.len(), "program"),
            paths.len()
        ),
        started,
    ));

    // Each program file is checked once, however many processes run it.
    let started = Instant::now();
    let mut checked: HashMap<String, Signed> = HashMap::new();
    for path in paths.values() {
        checked
            .entry(path.to_lowercase())
            .or_insert_with(|| signed(path));
    }
    steps.push(Step::new(
        "Checked who signed each program",
        "Asked Windows whether each program is signed, without going online",
        "WinVerifyTrust with local information only",
        count_of(checked.len(), "file"),
        started,
    ));

    taken.processes = pids
        .into_iter()
        .map(|pid| {
            let path = paths.get(&pid).cloned();
            let signature = match &path {
                Some(path) => checked[&path.to_lowercase()].clone(),
                None => Signed::Unavailable(match pid {
                    0 => "Connections that are closing belong to no program".to_string(),
                    4 => "This is Windows itself".to_string(),
                    _ => "Windows did not give its location".to_string(),
                }),
            };
            Process {
                pid,
                name: names.get(&pid).cloned(),
                path,
                services: services.get(&pid).cloned().unwrap_or_default(),
                signature,
            }
        })
        .collect();
    (taken, steps)
}

// =========================
// Sockets
// =========================

// Asks for one of Windows' tables. The first word is the number of rows that follow.
fn table(read: impl Fn(Option<*mut c_void>, &mut u32) -> u32) -> Option<Vec<u32>> {
    let mut size = 0u32;
    read(None, &mut size);
    // The table can grow between two calls, so it is tried a few times.
    for _ in 0..4 {
        let mut buffer = vec![0u32; (size as usize).div_ceil(4) + 256];
        size = (buffer.len() * 4) as u32;
        let status = read(Some(buffer.as_mut_ptr().cast()), &mut size);
        if status == NO_ERROR.0 {
            return Some(buffer);
        }
        if status != ERROR_INSUFFICIENT_BUFFER.0 {
            return None;
        }
    }
    None
}

unsafe fn rows<T>(table: &[u32]) -> &[T] {
    let count = table[0] as usize;
    // The rows are made of 32-bit fields and bytes, and start right after the count.
    unsafe { std::slice::from_raw_parts(table.as_ptr().add(1).cast::<T>(), count) }
}

// A port is held in the low 16 bits, in network byte order.
fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

fn v4(raw: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))
}

fn v6(raw: [u8; 16]) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(raw))
}

fn tcp_table(family: u16) -> Option<Vec<u32>> {
    table(|buffer, size| unsafe {
        GetExtendedTcpTable(
            buffer,
            size,
            false,
            family.into(),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    })
}

fn udp_table(family: u16) -> Option<Vec<u32>> {
    table(|buffer, size| unsafe {
        GetExtendedUdpTable(buffer, size, false, family.into(), UDP_TABLE_OWNER_PID, 0)
    })
}

// 2 is Windows' number for a socket waiting for connections, which has no other end.
fn other_end(state: u32, address: IpAddr, port: u16) -> Option<(IpAddr, u16)> {
    (state != 2).then_some((address, port))
}

fn endpoints(taken: &mut Snapshot) {
    let found = &mut taken.endpoints;
    match tcp_table(AF_INET.0) {
        Some(data) => found.extend(unsafe { rows::<MIB_TCPROW_OWNER_PID>(&data) }.iter().map(
            |r| Endpoint {
                protocol: Protocol::Tcp,
                local: v4(r.dwLocalAddr),
                local_port: port(r.dwLocalPort),
                remote: other_end(r.dwState, v4(r.dwRemoteAddr), port(r.dwRemotePort)),
                state: r.dwState,
                pid: r.dwOwningPid,
            },
        )),
        None => taken.missing.push("IPv4 TCP".to_string()),
    }
    match tcp_table(AF_INET6.0) {
        Some(data) => found.extend(unsafe { rows::<MIB_TCP6ROW_OWNER_PID>(&data) }.iter().map(
            |r| Endpoint {
                protocol: Protocol::Tcp,
                local: v6(r.ucLocalAddr),
                local_port: port(r.dwLocalPort),
                remote: other_end(r.dwState, v6(r.ucRemoteAddr), port(r.dwRemotePort)),
                state: r.dwState,
                pid: r.dwOwningPid,
            },
        )),
        None => taken.missing.push("IPv6 TCP".to_string()),
    }
    match udp_table(AF_INET.0) {
        Some(data) => found.extend(unsafe { rows::<MIB_UDPROW_OWNER_PID>(&data) }.iter().map(
            |r| Endpoint {
                protocol: Protocol::Udp,
                local: v4(r.dwLocalAddr),
                local_port: port(r.dwLocalPort),
                remote: None,
                state: 0,
                pid: r.dwOwningPid,
            },
        )),
        None => taken.missing.push("IPv4 UDP".to_string()),
    }
    match udp_table(AF_INET6.0) {
        Some(data) => found.extend(unsafe { rows::<MIB_UDP6ROW_OWNER_PID>(&data) }.iter().map(
            |r| Endpoint {
                protocol: Protocol::Udp,
                local: v6(r.ucLocalAddr),
                local_port: port(r.dwLocalPort),
                remote: None,
                state: 0,
                pid: r.dwOwningPid,
            },
        )),
        None => taken.missing.push("IPv6 UDP".to_string()),
    }
}

// =========================
// Programs
// =========================

fn text(wide: &[u16]) -> String {
    let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    String::from_utf16_lossy(&wide[..end])
}

// Every running process's name, which Windows gives even when it keeps the location back.
fn names() -> HashMap<u32, String> {
    let mut found = HashMap::new();
    let Ok(snapshot) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return found;
    };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut more = unsafe { Process32FirstW(snapshot, &mut entry) };
    while more.is_ok() {
        found.insert(entry.th32ProcessID, printable(&text(&entry.szExeFile), 80));
        more = unsafe { Process32NextW(snapshot, &mut entry) };
    }
    let _ = unsafe { CloseHandle(snapshot) };
    found
}

// Fails for protected processes and for ones that have ended.
fn path(pid: u32) -> Option<String> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut buffer = vec![0u16; 32768];
    let mut length = buffer.len() as u32;
    let read = unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut length,
        )
    };
    let _ = unsafe { CloseHandle(process) };
    read.ok()?;
    Some(String::from_utf16_lossy(&buffer[..length as usize]))
}

// Checks a program's signature, unless reading the file would go over the network.
pub fn signed(path: &str) -> Signed {
    // 4 is Windows' number for a network drive.
    let root: Vec<u16> = path
        .chars()
        .take(3)
        .collect::<String>()
        .encode_utf16()
        .chain([0])
        .collect();
    if path.starts_with(r"\\") || unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } == 4 {
        return Signed::Unavailable("It is on a network drive, so it was not read".to_string());
    }
    match signature(Path::new(path)) {
        Signature::Signed(publisher) => Signed::Valid(publisher),
        Signature::Catalog => Signed::Windows,
        Signature::Unsigned => Signed::Unsigned,
        Signature::Broken(reason) => Signed::Invalid(reason.to_string()),
        Signature::Unknown => Signed::Unavailable("Windows could not check it offline".to_string()),
    }
}

// The services running in each process, which tells shared host processes apart.
fn services() -> HashMap<u32, Vec<String>> {
    let mut found: HashMap<u32, Vec<String>> = HashMap::new();
    let Ok(manager) = (unsafe {
        OpenSCManagerW(
            None,
            None,
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        )
    }) else {
        return found;
    };
    // u64 keeps the buffer aligned for the structures Windows writes into it. 256 KB is the most
    // one call can return.
    let mut buffer = vec![0u64; 32 * 1024];
    let mut resume = 0;
    loop {
        let (mut needed, mut count) = (0, 0);
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<u8>(), buffer.len() * 8)
        };
        let result = unsafe {
            EnumServicesStatusExW(
                manager,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                Some(bytes),
                &mut needed,
                &mut count,
                Some(&mut resume),
                None,
            )
        };
        let entries = unsafe {
            std::slice::from_raw_parts(
                buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                count as usize,
            )
        };
        for entry in entries {
            let name = unsafe { entry.lpDisplayName.to_string() }.unwrap_or_default();
            found
                .entry(entry.ServiceStatusProcess.dwProcessId)
                .or_default()
                .push(printable(&name, 80));
        }
        // An error with entries means there are more to fetch.
        if result.is_ok() || count == 0 {
            break;
        }
    }
    let _ = unsafe { CloseServiceHandle(manager) };
    found
}
