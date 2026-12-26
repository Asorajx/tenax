// Turns what Windows holds into cards and a device list. There is no Windows code here, so every
// case can be tested with made-up values. One reading cannot show an attack, so nothing is called
// one.

use std::net::IpAddr;

use super::{Adapter, Device, Facts, Kind, Neighbour, Proxy, Seen, Wifi};
use crate::finding::{Detail, Finding, Status, Verdict, count_of, detail};
use crate::ip_info::address::classify;
use crate::ip_info::external::printable;

const MAX_DEVICES: usize = 256;
// The most hosts entries listed on the card.
const MAX_ENTRIES: usize = 20;

struct Check {
    id: &'static str,
    title: &'static str,
    checked: &'static str,
    why: &'static str,
}

const CONNECTION: Check = Check {
    id: "connection",
    title: "Connection",
    checked: "I read which connections are up.",
    why: "It shows which way this PC reaches the internet.",
};
const ADDRESSES: Check = Check {
    id: "addresses",
    title: "This PC's addresses",
    checked: "I read the addresses on each connection and where they came from.",
    why: "DHCP hands out addresses, so a server you do not expect could also hand out a false gateway or DNS server.",
};
const GATEWAY: Check = Check {
    id: "gateway",
    title: "Gateway",
    checked: "I read the gateway and the hardware address Windows holds for it.",
    why: "All internet traffic goes through it, so it is what ARP poisoning tries to imitate.",
};
const DNS: Check = Check {
    id: "dns",
    title: "DNS servers",
    checked: "I read which servers this PC asks to turn names into addresses.",
    why: "A changed DNS server can send you to a false website.",
};
const WIFI: Check = Check {
    id: "wifi",
    title: "Wi-Fi security",
    checked: "I read how the connected Wi-Fi network is secured.",
    why: "An open or WEP network lets others nearby read or change what you send.",
};
const PROXY: Check = Check {
    id: "proxy",
    title: "Proxy",
    checked: "I read your Windows proxy settings.",
    why: "A proxy sees the web traffic sent through it.",
};
const HOSTS: Check = Check {
    id: "hosts",
    title: "Hosts file",
    checked: "I read the names this PC points somewhere by hand.",
    why: "An entry here overrides DNS, so it can send a real website's name to another computer.",
};
const SHARED: Check = Check {
    id: "shared",
    title: "Shared hardware address",
    checked: "I compared the hardware addresses Windows holds.",
    why: "One device answering for several addresses is normal for some, and also how ARP poisoning looks.",
};

fn card(
    check: &Check,
    status: Status,
    summary: impl Into<String>,
    details: Vec<Detail>,
    action: Option<&str>,
    note: Option<&str>,
) -> Finding {
    Finding {
        id: check.id.to_string(),
        status,
        title: check.title.to_string(),
        summary: summary.into(),
        checked: check.checked.to_string(),
        why: check.why.to_string(),
        action: action.map(str::to_string),
        details,
        // What the check is for is shown under what was seen.
        note: Some(note.map_or_else(
            || check.why.to_string(),
            |note| format!("{note} {}", check.why),
        )),
        urls: Vec::new(),
        steps: Vec::new(),
    }
}

fn failed(check: &Check, reason: &str) -> Finding {
    card(
        check,
        Status::Unknown,
        "Could not read",
        vec![detail("Reason", reason)],
        None,
        None,
    )
}

fn hardware(mac: [u8; 6]) -> String {
    mac.map(|byte| format!("{byte:02X}")).join("-")
}

// Made up by the device and not by its maker, which the second bit of the first byte says.
fn is_private(mac: [u8; 6]) -> bool {
    mac[0] & 2 != 0
}

// Group addresses stand for many devices and not for one.
fn is_one_device(neighbour: &Neighbour) -> bool {
    let group = match neighbour.ip {
        IpAddr::V4(ip) => ip.is_multicast() || ip.is_broadcast(),
        IpAddr::V6(ip) => ip.is_multicast(),
    };
    !group && neighbour.mac[0] & 1 == 0
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Wired => "Ethernet",
        Kind::Wifi => "Wi-Fi",
        Kind::Vpn => "VPN or tunnel",
        Kind::Other => "Other",
    }
}

// The connection that reaches the internet: the one with a gateway that Windows prefers.
fn main_adapter(adapters: &[Adapter]) -> Option<&Adapter> {
    adapters
        .iter()
        .filter(|adapter| !adapter.gateways.is_empty())
        .min_by_key(|adapter| adapter.metric)
}

fn on(adapter: &Adapter, neighbour: &Neighbour) -> bool {
    let index = if neighbour.ip.is_ipv4() {
        adapter.index_v4
    } else {
        adapter.index_v6
    };
    neighbour.index == index
}

// =========================
// Devices
// =========================

// One entry for each hardware address on a connection, with this PC and the router first.
fn devices(adapters: &[Adapter], neighbours: &[Neighbour]) -> Vec<Device> {
    let main = main_adapter(adapters);
    let is_main = |adapter: &Adapter| main.is_some_and(|main| std::ptr::eq(main, adapter));
    let mut found: Vec<Device> = Vec::new();

    if let Some(adapter) = main {
        found.push(Device {
            label: "This PC".to_string(),
            addresses: adapter
                .addresses
                .iter()
                .map(|(ip, _)| ip.to_string())
                .collect(),
            mac: adapter.mac.map(hardware).unwrap_or_default(),
            connection: adapter.name.clone(),
            seen: "Now".to_string(),
            private: adapter.mac.is_some_and(is_private),
            router: false,
            this_pc: true,
            main: true,
        });
    }

    for neighbour in neighbours.iter().filter(|n| is_one_device(n)) {
        let Some(adapter) = adapters.iter().find(|adapter| on(adapter, neighbour)) else {
            continue;
        };
        let mac = hardware(neighbour.mac);
        let router = is_main(adapter) && adapter.gateways.contains(&neighbour.ip);
        let seen = match neighbour.seen {
            Seen::Recently => "Reached recently",
            Seen::Earlier => "Seen earlier",
            Seen::Fixed => "Fixed entry",
        };
        let same = found.iter().position(|device| {
            !device.this_pc && device.mac == mac && device.connection == adapter.name
        });
        match same {
            Some(at) => {
                let device = &mut found[at];
                device.addresses.push(neighbour.ip.to_string());
                device.router |= router;
                if neighbour.seen == Seen::Recently {
                    device.seen = seen.to_string();
                }
            }
            None if found.len() < MAX_DEVICES => found.push(Device {
                label: String::new(),
                addresses: vec![neighbour.ip.to_string()],
                mac,
                connection: adapter.name.clone(),
                seen: seen.to_string(),
                private: is_private(neighbour.mac),
                router,
                this_pc: false,
                main: is_main(adapter),
            }),
            None => {}
        }
    }

    for device in &mut found {
        // IPv4 first, since it is the address people know.
        device
            .addresses
            .sort_by_key(|address| (address.contains(':'), address.parse::<IpAddr>().ok()));
        device.addresses.dedup();
        if !device.this_pc {
            device.label = if device.router { "Router" } else { "Device" }.to_string();
        }
    }
    found.sort_by_key(|device| {
        (
            !device.this_pc,
            !device.router,
            !device.main,
            device
                .addresses
                .first()
                .and_then(|a| a.parse::<IpAddr>().ok()),
        )
    });
    found
}

// DNS servers that are public addresses, which IP Information can say something about.
pub fn public_dns(facts: &Facts) -> Vec<String> {
    let mut found: Vec<String> = facts
        .adapters
        .iter()
        .flatten()
        .flat_map(|adapter| &adapter.dns)
        .filter(|server| classify(**server).scope.external())
        .map(IpAddr::to_string)
        .collect();
    found.sort();
    found.dedup();
    found
}

// =========================
// Cards
// =========================

fn connection_card(adapters: &[Adapter]) -> Finding {
    let details = adapters
        .iter()
        .map(|adapter| {
            let route = if adapter.gateways.is_empty() {
                "no gateway"
            } else {
                "has a gateway"
            };
            detail(
                &adapter.name,
                format!("{}, {route}", kind_name(adapter.kind)),
            )
        })
        .collect();
    let vpn = adapters.iter().any(|adapter| adapter.kind == Kind::Vpn);
    let summary = match main_adapter(adapters) {
        Some(adapter) if adapter.name == kind_name(adapter.kind) => adapter.name.clone(),
        Some(adapter) => format!("{} · {}", kind_name(adapter.kind), adapter.name),
        None => "No connection to the internet".to_string(),
    };
    card(
        &CONNECTION,
        Status::Info,
        summary,
        details,
        None,
        vpn.then_some("A VPN or tunnel is up, so some traffic may go through it first."),
    )
}

fn addresses_card(adapters: &[Adapter]) -> Finding {
    let mut details = Vec::new();
    for adapter in adapters {
        for (ip, prefix) in &adapter.addresses {
            details.push(detail(&adapter.name, format!("{ip}/{prefix}")));
        }
        if let Some(server) = adapter.dhcp_server {
            details.push(detail(
                &adapter.name,
                format!("Given by DHCP server {server}"),
            ));
        }
    }
    let count = adapters.iter().map(|a| a.addresses.len()).sum();
    card(
        &ADDRESSES,
        Status::Info,
        count_of(count, "address"),
        details,
        None,
        None,
    )
}

fn gateway_card(adapters: &[Adapter], devices: &[Device]) -> Finding {
    let Some(adapter) = main_adapter(adapters) else {
        return card(&GATEWAY, Status::Info, "None", Vec::new(), None, None);
    };
    let mut details: Vec<Detail> = adapter
        .gateways
        .iter()
        .map(|gateway| detail("Address", gateway.to_string()))
        .collect();
    let router = devices.iter().find(|device| device.router);
    if let Some(router) = router {
        details.push(detail("Hardware address", &router.mac));
    }
    let summary = adapter
        .gateways
        .iter()
        .find(|g| g.is_ipv4())
        .unwrap_or(&adapter.gateways[0]);
    card(
        &GATEWAY,
        Status::Info,
        summary.to_string(),
        details,
        None,
        None,
    )
}

fn dns_card(adapters: &[Adapter]) -> Finding {
    let mut details = Vec::new();
    let mut servers: Vec<IpAddr> = Vec::new();
    for adapter in adapters {
        for server in &adapter.dns {
            // Placeholders Windows lists when no IPv6 server is set.
            if server.to_string().starts_with("fec0:0:0:ffff::") {
                continue;
            }
            let from = if adapter.gateways.contains(server) {
                format!("{server} (the router)")
            } else {
                server.to_string()
            };
            details.push(detail(&adapter.name, from));
            if !servers.contains(server) {
                servers.push(*server);
            }
        }
    }
    let summary = if servers.is_empty() {
        "None set".to_string()
    } else {
        count_of(servers.len(), "server")
    };
    card(&DNS, Status::Info, summary, details, None, None)
}

// The names Windows uses for how a network is secured, with how much that protects.
fn security(auth: i32, cipher: i32) -> (&'static str, Status) {
    // 1, 5 and 257 are the WEP ciphers, and 2 is TKIP.
    if matches!(cipher, 1 | 5 | 257) || auth == 2 {
        return ("WEP", Status::Warning);
    }
    match auth {
        1 if cipher == 0 => ("Open, no password", Status::Warning),
        3..=5 => ("WPA, which is out of date", Status::Warning),
        6 if cipher == 2 => ("WPA2 with TKIP, which is out of date", Status::Warning),
        7 if cipher == 2 => ("WPA2 with TKIP, which is out of date", Status::Warning),
        6 => ("WPA2 Enterprise", Status::Ok),
        7 => ("WPA2 Personal", Status::Ok),
        8 | 11 => ("WPA3 Enterprise", Status::Ok),
        9 => ("WPA3 Personal", Status::Ok),
        10 => ("Encrypted without a password", Status::Info),
        _ => ("A type Tenax does not know", Status::Limited),
    }
}

fn wifi_card(wifi: &Wifi) -> Finding {
    match wifi {
        Wifi::NotConnected => card(&WIFI, Status::Info, "Not on Wi-Fi", Vec::new(), None, None),
        Wifi::NeedsLocation => card(
            &WIFI,
            Status::Limited,
            "Needs location access",
            Vec::new(),
            Some(
                "To show this, turn on location access for desktop apps in Windows Settings, Privacy & security, Location.",
            ),
            Some("Windows treats Wi-Fi details as location information."),
        ),
        Wifi::Failed(reason) => failed(&WIFI, reason),
        Wifi::Connected { name, auth, cipher } => {
            let (words, status) = security(*auth, *cipher);
            let action = (status == Status::Warning).then_some(
                "Use a network with WPA2 or WPA3. If this is your router, change its security setting.",
            );
            card(
                &WIFI,
                status,
                words,
                vec![detail("Network", name), detail("Security", words)],
                action,
                None,
            )
        }
    }
}

fn proxy_card(proxy: &Proxy) -> Finding {
    let mut details = Vec::new();
    if let Some(server) = &proxy.server {
        details.push(detail("Server", server));
    }
    if let Some(script) = &proxy.script {
        details.push(detail("Setup script", script));
    }
    if details.is_empty() {
        return card(&PROXY, Status::Info, "Not set", details, None, None);
    }
    card(
        &PROXY,
        Status::Info,
        "In use",
        details,
        None,
        Some(
            "Work and school networks and some security software set one. If you do not know why it is there, look in Windows Settings, Network & internet, Proxy.",
        ),
    )
}

// Names that only mean something on this PC or the local network.
fn is_local_name(name: &str) -> bool {
    !name.contains('.')
        || [
            ".localhost",
            ".local",
            ".lan",
            ".internal",
            ".test",
            ".home.arpa",
        ]
        .iter()
        .any(|ending| name.ends_with(ending))
}

fn hosts_card(text: &str) -> Finding {
    let mut redirected = Vec::new();
    let mut blocked = 0;
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.split('#').next().unwrap_or_default();
        let mut words = line.split_whitespace();
        let Some(Ok(ip)) = words.next().map(str::parse::<IpAddr>) else {
            continue;
        };
        for name in words {
            let name = name.to_ascii_lowercase();
            if is_local_name(&name) {
                continue;
            }
            // Pointing a name back at this PC, or nowhere, only stops it working.
            if ip.is_loopback() || ip.is_unspecified() {
                blocked += 1;
            } else {
                redirected.push((name, ip));
            }
        }
    }

    let mut details: Vec<Detail> = redirected
        .iter()
        .take(MAX_ENTRIES)
        .map(|(name, ip)| detail(&printable(name, 60), format!("→ {ip}")))
        .collect();
    if redirected.len() > MAX_ENTRIES {
        details.push(detail("More", (redirected.len() - MAX_ENTRIES).to_string()));
    }
    if blocked > 0 {
        details.push(detail("Names blocked", blocked.to_string()));
    }

    if !redirected.is_empty() {
        card(
            &HOSTS,
            Status::Warning,
            format!("{} sent elsewhere", count_of(redirected.len(), "name")),
            details,
            Some(
                "Check you know why each entry is there. If not, scan this PC and remove them from the hosts file.",
            ),
            Some("Developers and some software add entries on purpose."),
        )
    } else if blocked > 0 {
        card(
            &HOSTS,
            Status::Info,
            format!("{} blocked", count_of(blocked, "name")),
            details,
            None,
            Some("Ad blockers and some software block names this way."),
        )
    } else {
        card(
            &HOSTS,
            Status::Ok,
            "No websites redirected",
            details,
            None,
            None,
        )
    }
}

// Only shown when one hardware address holds several IPv4 addresses on the main connection.
fn shared_card(devices: &[Device]) -> Option<Finding> {
    let shared: Vec<&Device> = devices
        .iter()
        .filter(|device| {
            !device.this_pc
                && device.main
                && device.addresses.iter().filter(|a| !a.contains(':')).count() > 1
        })
        .collect();
    if shared.is_empty() {
        return None;
    }
    let details = shared
        .iter()
        .map(|device| {
            let addresses: Vec<&str> = device
                .addresses
                .iter()
                .filter(|a| !a.contains(':'))
                .map(String::as_str)
                .collect();
            detail(&device.mac, addresses.join(", "))
        })
        .collect();
    Some(card(
        &SHARED,
        Status::Info,
        count_of(shared.len(), "device"),
        details,
        None,
        Some("Routers, range extenders and computers running virtual machines often do this."),
    ))
}

pub fn build(facts: &Facts) -> (Verdict, Vec<Finding>, Vec<Device>) {
    let neighbours = facts.neighbours.as_deref().unwrap_or_default();
    let mut found = Vec::new();
    let mut findings = Vec::new();

    match &facts.adapters {
        Ok(adapters) => {
            found = devices(adapters, neighbours);
            findings.push(connection_card(adapters));
            findings.push(addresses_card(adapters));
            findings.push(gateway_card(adapters, &found));
            findings.push(dns_card(adapters));
        }
        Err(reason) => findings.push(failed(&CONNECTION, reason)),
    }
    findings.push(wifi_card(&facts.wifi));
    findings.push(match &facts.proxy {
        Ok(proxy) => proxy_card(proxy),
        Err(reason) => failed(&PROXY, reason),
    });
    findings.push(match &facts.hosts {
        Ok(text) => hosts_card(text),
        Err(reason) => failed(&HOSTS, reason),
    });
    findings.extend(shared_card(&found));
    if let Err(reason) = &facts.neighbours {
        findings.push(failed(&SHARED, reason));
    }
    findings.sort_by_key(|finding| finding.status);

    let worst = findings
        .first()
        .map_or(Status::Unknown, |finding| finding.status);
    let (status, headline, words) = match worst {
        Status::Risk | Status::Warning => (
            Status::Warning,
            "Something here is worth a look.",
            "See the cards marked as needing attention. This does not show that you are being attacked.",
        ),
        Status::Unknown | Status::Limited => (
            Status::Limited,
            "Some settings could not be read.",
            "Nothing unusual was seen in the rest.",
        ),
        Status::Info | Status::Ok => (
            Status::Info,
            "Nothing unusual in the settings read.",
            "One reading cannot show that a network is safe.",
        ),
    };
    let verdict = Verdict {
        status,
        headline: headline.to_string(),
        detail: words.to_string(),
    };
    (verdict, findings, found)
}
