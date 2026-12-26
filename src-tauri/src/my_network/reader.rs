// Asks Windows for what it already knows about the network. Every call only reads, and none of
// them sends anything out. No admin rights are needed.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, HANDLE, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, GetIpNetTable2, IP_ADAPTER_ADDRESSES_LH, MIB_IPNET_TABLE2,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::NetworkManagement::WiFi::{
    WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST, WlanCloseHandle, WlanEnumInterfaces,
    WlanFreeMemory, WlanOpenHandle, WlanQueryInterface, wlan_interface_state_connected,
    wlan_intf_opcode_current_connection,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows::Win32::System::Registry::{
    HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW,
};
use windows::core::{PCWSTR, w};

use super::{Adapter, Facts, Kind, Neighbour, Proxy, Seen, Wifi};
use crate::finding::{Step, count_of};
use crate::ip_info::external::printable;

// A hosts file larger than this is not read in full.
const MAX_HOSTS: usize = 1024 * 1024;

pub fn read() -> (Facts, Vec<Step>) {
    let mut steps = Vec::new();

    let adapters = traced(
        &mut steps,
        "Read this PC's network connections",
        "Read how this PC is connected",
        "GetAdaptersAddresses",
        adapters,
        |found| count_of(found.len(), "connection"),
    );
    let neighbours = traced(
        &mut steps,
        "Read the devices Windows remembers",
        "Read which devices this PC has talked to",
        "GetIpNetTable2",
        neighbours,
        |found| count_of(found.len(), "address"),
    );
    let started = Instant::now();
    let wifi = wifi();
    steps.push(Step::new(
        "Read how the Wi-Fi connection is secured",
        "Read the Wi-Fi security type",
        "WlanQueryInterface",
        match &wifi {
            Wifi::NotConnected => "Not connected over Wi-Fi".to_string(),
            Wifi::NeedsLocation => "Windows needs location access for this".to_string(),
            Wifi::Connected { .. } => "Read".to_string(),
            Wifi::Failed(reason) => reason.clone(),
        },
        started,
    ));
    let proxy = traced(
        &mut steps,
        "Read the proxy settings",
        "Read whether web traffic goes through a proxy",
        "Registry, Internet Settings",
        proxy,
        |_| "Read".to_string(),
    );
    let hosts = traced(
        &mut steps,
        "Read the hosts file",
        "Read the names pointed somewhere by hand",
        "Read System32\\drivers\\etc\\hosts",
        hosts,
        |_| "Read".to_string(),
    );

    let facts = Facts {
        adapters,
        neighbours,
        wifi,
        proxy,
        hosts,
    };
    (facts, steps)
}

// Runs one reading and records it. The log holds counts only, never addresses or names.
fn traced<T>(
    steps: &mut Vec<Step>,
    action: &str,
    plain: &str,
    method: &str,
    read: impl FnOnce() -> Result<T, String>,
    say: impl FnOnce(&T) -> String,
) -> Result<T, String> {
    let started = Instant::now();
    let result = read();
    let (ok, outcome) = match &result {
        Ok(value) => (true, say(value)),
        Err(reason) => (false, reason.clone()),
    };
    steps.push(Step {
        ok,
        ..Step::new(action, plain, method, outcome, started)
    });
    result
}

// =========================
// Connections
// =========================

// The address inside one of Windows' socket address structures.
unsafe fn ip(address: *const SOCKADDR) -> Option<IpAddr> {
    if address.is_null() {
        return None;
    }
    unsafe {
        match (*address).sa_family {
            AF_INET => {
                let v4 = &*address.cast::<SOCKADDR_IN>();
                Some(IpAddr::V4(Ipv4Addr::from(
                    v4.sin_addr.S_un.S_addr.to_ne_bytes(),
                )))
            }
            AF_INET6 => {
                let v6 = &*address.cast::<SOCKADDR_IN6>();
                Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

fn mac(bytes: &[u8], length: u32) -> Option<[u8; 6]> {
    let six: [u8; 6] = bytes.get(..6)?.try_into().ok()?;
    (length == 6 && six != [0; 6]).then_some(six)
}

fn adapters() -> Result<Vec<Adapter>, String> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size = 32 * 1024u32;
    // The list can grow between two calls, so a larger buffer is tried a few times.
    for _ in 0..3 {
        // u64 keeps the buffer aligned for the structures Windows writes into it.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let status = unsafe {
            GetAdaptersAddresses(AF_UNSPEC.0.into(), flags, None, Some(first), &mut size)
        };
        // 111 means the buffer was too small.
        if status == 111 {
            continue;
        }
        if status != NO_ERROR.0 {
            return Err(format!("Windows returned error {status}"));
        }

        let mut found = Vec::new();
        let mut next = first;
        while !next.is_null() {
            let item = unsafe { &*next };
            next = item.Next;
            // 24 is the loopback connection inside this PC.
            if item.OperStatus != IfOperStatusUp || item.IfType == 24 {
                continue;
            }
            let mut adapter = Adapter {
                name: printable(
                    &unsafe { item.FriendlyName.to_string() }.unwrap_or_default(),
                    80,
                ),
                kind: match item.IfType {
                    6 => Kind::Wired,
                    71 => Kind::Wifi,
                    23 | 53 | 131 => Kind::Vpn,
                    _ => Kind::Other,
                },
                index_v4: unsafe { item.Anonymous1.Anonymous.IfIndex },
                index_v6: item.Ipv6IfIndex,
                mac: mac(&item.PhysicalAddress, item.PhysicalAddressLength),
                addresses: Vec::new(),
                gateways: Vec::new(),
                dns: Vec::new(),
                dhcp_server: unsafe { ip(item.Dhcpv4Server.lpSockaddr) },
                metric: item.Ipv4Metric,
            };
            unsafe {
                let mut unicast = item.FirstUnicastAddress;
                while !unicast.is_null() {
                    if let Some(address) = ip((*unicast).Address.lpSockaddr) {
                        adapter
                            .addresses
                            .push((address, (*unicast).OnLinkPrefixLength));
                    }
                    unicast = (*unicast).Next;
                }
                let mut gateway = item.FirstGatewayAddress;
                while !gateway.is_null() {
                    adapter.gateways.extend(ip((*gateway).Address.lpSockaddr));
                    gateway = (*gateway).Next;
                }
                let mut server = item.FirstDnsServerAddress;
                while !server.is_null() {
                    adapter.dns.extend(ip((*server).Address.lpSockaddr));
                    server = (*server).Next;
                }
            }
            found.push(adapter);
        }
        return Ok(found);
    }
    Err("The list of connections kept changing".to_string())
}

fn neighbours() -> Result<Vec<Neighbour>, String> {
    let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    unsafe { GetIpNetTable2(AF_UNSPEC, &mut table) }
        .ok()
        .map_err(|error| error.message())?;
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let found = rows
        .iter()
        .filter_map(|row| {
            // 4 stale, 5 reachable, 6 permanent. Lower states have no answer yet, or none came.
            let seen = match row.State.0 {
                2 | 3 | 5 => Seen::Recently,
                4 => Seen::Earlier,
                6 => Seen::Fixed,
                _ => return None,
            };
            Some(Neighbour {
                index: row.InterfaceIndex,
                ip: unsafe { ip((&raw const row.Address).cast()) }?,
                mac: mac(&row.PhysicalAddress, row.PhysicalAddressLength)?,
                seen,
            })
        })
        .collect();
    unsafe { FreeMibTable(table.cast::<c_void>()) };
    Ok(found)
}

// =========================
// Wi-Fi, proxy and hosts
// =========================

fn wifi() -> Wifi {
    let mut version = 0;
    let mut handle = HANDLE::default();
    // Fails on a PC with no Wi-Fi service.
    if unsafe { WlanOpenHandle(2, None, &mut version, &mut handle) } != NO_ERROR.0 {
        return Wifi::NotConnected;
    }
    let result = connected_wifi(handle);
    unsafe { WlanCloseHandle(handle, None) };
    result
}

fn connected_wifi(handle: HANDLE) -> Wifi {
    let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
    let status = unsafe { WlanEnumInterfaces(handle, None, &mut list) };
    if status != NO_ERROR.0 {
        return Wifi::Failed(format!("Windows returned error {status}"));
    }
    let interfaces = unsafe {
        std::slice::from_raw_parts(
            (*list).InterfaceInfo.as_ptr(),
            (*list).dwNumberOfItems as usize,
        )
    };

    let mut result = Wifi::NotConnected;
    for interface in interfaces {
        if interface.isState != wlan_interface_state_connected {
            continue;
        }
        let mut size = 0;
        let mut data: *mut c_void = std::ptr::null_mut();
        let status = unsafe {
            WlanQueryInterface(
                handle,
                &interface.InterfaceGuid,
                wlan_intf_opcode_current_connection,
                None,
                &mut size,
                &mut data,
                None,
            )
        };
        result = if status == ERROR_ACCESS_DENIED.0 {
            Wifi::NeedsLocation
        } else if status != NO_ERROR.0 || (size as usize) < size_of::<WLAN_CONNECTION_ATTRIBUTES>()
        {
            Wifi::Failed(format!("Windows returned error {status}"))
        } else {
            let connection = unsafe { &*data.cast::<WLAN_CONNECTION_ATTRIBUTES>() };
            let ssid = connection.wlanAssociationAttributes.dot11Ssid;
            let length = (ssid.uSSIDLength as usize).min(ssid.ucSSID.len());
            Wifi::Connected {
                name: printable(&String::from_utf8_lossy(&ssid.ucSSID[..length]), 40),
                auth: connection.wlanSecurityAttributes.dot11AuthAlgorithm.0,
                cipher: connection.wlanSecurityAttributes.dot11CipherAlgorithm.0,
            }
        };
        if !data.is_null() {
            unsafe { WlanFreeMemory(data) };
        }
        break;
    }
    unsafe { WlanFreeMemory(list.cast()) };
    result
}

const INTERNET_SETTINGS: PCWSTR =
    w!("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");

fn setting_text(name: PCWSTR) -> Result<Option<String>, String> {
    let mut buffer = [0u16; 1024];
    let mut size = size_of_val(&buffer) as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            INTERNET_SETTINGS,
            name,
            RRF_RT_REG_SZ,
            None,
            Some(buffer.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    status.ok().map_err(|error| error.message())?;
    let text = String::from_utf16_lossy(&buffer);
    let text = text.trim_end_matches('\0');
    Ok((!text.is_empty()).then(|| printable(text, 200)))
}

fn proxy() -> Result<Proxy, String> {
    let mut enabled = 0u32;
    let mut size = size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            INTERNET_SETTINGS,
            w!("ProxyEnable"),
            RRF_RT_REG_DWORD,
            None,
            Some((&mut enabled as *mut u32).cast()),
            Some(&mut size),
        )
    };
    if status != ERROR_FILE_NOT_FOUND {
        status.ok().map_err(|error| error.message())?;
    }
    let server = if enabled == 0 {
        None
    } else {
        setting_text(w!("ProxyServer"))?
    };
    Ok(Proxy {
        server,
        script: setting_text(w!("AutoConfigURL"))?,
    })
}

fn hosts() -> Result<String, String> {
    let root = std::env::var_os("SystemRoot").ok_or("Windows did not say where it is")?;
    let path = std::path::Path::new(&root).join("System32\\drivers\\etc\\hosts");
    match std::fs::read(path) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_HOSTS)]).into_owned()),
        // No hosts file means nothing is pointed anywhere.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(error.to_string()),
    }
}
