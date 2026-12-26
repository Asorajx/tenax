// Every case uses made-up connections and devices. The one test that reads this PC prints counts
// only, never addresses or names.

use std::net::IpAddr;

use super::findings::build;
use super::*;
use crate::finding::Status;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn adapter() -> Adapter {
    Adapter {
        name: "Wi-Fi".to_string(),
        kind: Kind::Wifi,
        index_v4: 7,
        index_v6: 7,
        mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
        addresses: vec![(ip("192.168.1.20"), 24), (ip("fe80::20"), 64)],
        gateways: vec![ip("192.168.1.1")],
        dns: vec![ip("192.168.1.1"), ip("fec0:0:0:ffff::1")],
        dhcp_server: Some(ip("192.168.1.1")),
        metric: 25,
    }
}

fn neighbour(address: &str, last: u8) -> Neighbour {
    Neighbour {
        index: 7,
        ip: ip(address),
        mac: [0x00, 0xAA, 0xBB, 0xCC, 0xDD, last],
        seen: Seen::Recently,
    }
}

fn facts() -> Facts {
    Facts {
        adapters: Ok(vec![adapter()]),
        neighbours: Ok(vec![
            neighbour("192.168.1.1", 1),
            neighbour("fe80::1", 1),
            neighbour("192.168.1.30", 2),
        ]),
        wifi: Wifi::Connected {
            name: "Example".to_string(),
            auth: 7,
            cipher: 4,
        },
        proxy: Ok(Proxy::default()),
        hosts: Ok("# comment\n127.0.0.1 localhost\n".to_string()),
    }
}

fn card<'a>(findings: &'a [Finding], id: &str) -> &'a Finding {
    findings
        .iter()
        .find(|finding| finding.id == id)
        .unwrap_or_else(|| panic!("no {id} card"))
}

#[test]
fn an_ordinary_home_network_has_no_warnings() {
    let (verdict, findings, devices) = build(&facts());
    assert_eq!(verdict.status, Status::Info);
    assert!(findings.iter().all(|f| f.status >= Status::Info));
    assert_eq!(card(&findings, "wifi").summary, "WPA2 Personal");
    assert_eq!(card(&findings, "gateway").summary, "192.168.1.1");
    assert_eq!(card(&findings, "dns").summary, "1 server");
    assert_eq!(devices.len(), 3);
    assert!(devices[0].this_pc);
    assert_eq!(devices[1].label, "Router");
    // Both of the router's addresses are one device, IPv4 first.
    assert_eq!(devices[1].addresses, ["192.168.1.1", "fe80::1"]);
    assert_eq!(devices[2].label, "Device");
}

#[test]
fn only_public_dns_servers_are_offered_for_a_lookup() {
    let mut facts = facts();
    assert!(super::findings::public_dns(&facts).is_empty());
    let mut first = adapter();
    first.dns = vec![ip("192.168.1.1"), ip("9.9.9.9"), ip("fe80::1")];
    facts.adapters = Ok(vec![first.clone(), first]);
    assert_eq!(super::findings::public_dns(&facts), ["9.9.9.9"]);
}

#[test]
fn leaves_out_group_addresses_and_other_connections() {
    let mut facts = facts();
    let mut multicast = neighbour("224.0.0.22", 3);
    multicast.mac = [0x01, 0x00, 0x5E, 0x00, 0x00, 0x16];
    let mut broadcast = neighbour("192.168.1.255", 4);
    broadcast.mac = [0xFF; 6];
    let mut elsewhere = neighbour("10.0.0.9", 5);
    elsewhere.index = 99;
    let mut phone = neighbour("192.168.1.40", 6);
    phone.mac[0] = 0xDA;
    facts.neighbours = Ok(vec![multicast, broadcast, elsewhere, phone]);
    let (_, _, devices) = build(&facts);
    assert_eq!(devices.len(), 2);
    assert!(devices[1].private);
    assert_eq!(devices[1].mac, "DA-AA-BB-CC-DD-06");
}

#[test]
fn one_hardware_address_with_two_addresses_is_only_a_note() {
    let mut facts = facts();
    facts.neighbours = Ok(vec![
        neighbour("192.168.1.1", 1),
        neighbour("192.168.1.9", 1),
    ]);
    let (verdict, findings, _) = build(&facts);
    assert_eq!(card(&findings, "shared").status, Status::Info);
    assert_eq!(verdict.status, Status::Info);
}

#[test]
fn weak_wifi_is_a_warning() {
    for (auth, cipher) in [(1, 0), (1, 257), (2, 1), (4, 2), (7, 2)] {
        let mut facts = facts();
        facts.wifi = Wifi::Connected {
            name: "Example".to_string(),
            auth,
            cipher,
        };
        let (verdict, findings, _) = build(&facts);
        assert_eq!(
            card(&findings, "wifi").status,
            Status::Warning,
            "{auth} {cipher}"
        );
        assert_eq!(verdict.status, Status::Warning);
        assert_eq!(findings[0].id, "wifi");
    }
}

#[test]
fn withheld_wifi_details_are_not_called_safe() {
    let mut facts = facts();
    facts.wifi = Wifi::NeedsLocation;
    let (verdict, findings, _) = build(&facts);
    assert_eq!(card(&findings, "wifi").status, Status::Limited);
    assert_eq!(verdict.status, Status::Limited);
}

#[test]
fn hosts_entries_are_sorted_into_redirected_and_blocked() {
    let mut facts = facts();
    facts.hosts = Ok("\u{feff}0.0.0.0 ads.example.com\n10.0.0.5 nas.local printer\n".to_string());
    let (_, findings, _) = build(&facts);
    assert_eq!(card(&findings, "hosts").summary, "1 name blocked");
    facts.hosts = Ok("203.0.113.9  Bank.example.com  # added\nnonsense line\n".to_string());
    let (_, findings, _) = build(&facts);
    let hosts = card(&findings, "hosts");
    assert_eq!(hosts.status, Status::Warning);
    assert_eq!(hosts.details[0].label, "bank.example.com");
}

#[test]
fn a_reading_that_failed_is_said_and_the_rest_still_show() {
    let mut facts = facts();
    facts.adapters = Err("refused".to_string());
    facts.neighbours = Err("refused".to_string());
    let (verdict, findings, devices) = build(&facts);
    assert_eq!(verdict.status, Status::Limited);
    assert!(devices.is_empty());
    assert_eq!(card(&findings, "connection").status, Status::Unknown);
    assert_eq!(card(&findings, "wifi").status, Status::Ok);
}

#[test]
fn a_proxy_is_shown_as_a_note() {
    let mut facts = facts();
    facts.proxy = Ok(Proxy {
        server: Some("proxy.example.com:8080".to_string()),
        script: None,
    });
    let (_, findings, _) = build(&facts);
    assert_eq!(card(&findings, "proxy").status, Status::Info);
    assert_eq!(card(&findings, "proxy").summary, "In use");
}

// Writes the report for a made-up network, used to show the page without real devices.
#[test]
#[ignore = "writes a sample report"]
fn writes_a_sample_report() {
    let Ok(path) = std::env::var("SAMPLE_REPORT") else {
        return;
    };
    let mut facts = facts();
    let mut neighbours = facts.neighbours.clone().unwrap();
    for (n, address) in [(10, "31"), (11, "42"), (12, "57"), (13, "64"), (14, "80")] {
        let mut device = neighbour(&format!("192.168.1.{address}"), n);
        if n % 2 == 0 {
            device.mac[0] = 0xDA;
            device.seen = Seen::Earlier;
        }
        neighbours.push(device);
    }
    facts.neighbours = Ok(neighbours);
    facts.hosts = Ok("203.0.113.9 bank.example.com\n".to_string());
    let (verdict, findings, devices) = build(&facts);
    let report = NetworkReport {
        verdict,
        findings,
        devices,
        public_dns: super::findings::public_dns(&facts),
    };
    std::fs::write(path, serde_json::to_string(&report).unwrap()).unwrap();
}

#[cfg(windows)]
#[test]
#[ignore = "reads this PC"]
fn reads_this_pc() {
    let (facts, steps) = super::reader::read();
    for step in &steps {
        println!("{} | {} | {}", step.ok, step.action, step.result);
    }
    let (verdict, findings, devices) = build(&facts);
    println!("{:?} {}", verdict.status, verdict.headline);
    for finding in &findings {
        println!("{:?} {}", finding.status, finding.title);
    }
    println!(
        "devices: {}, routers: {}, on the main connection: {}",
        devices.len(),
        devices.iter().filter(|d| d.router).count(),
        devices.iter().filter(|d| d.main).count()
    );
}
