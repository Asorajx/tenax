// The rules are tested with made-up snapshots. The reader is tested against sockets this test
// opens on this PC only.

use std::net::IpAddr;

use super::findings::build;
use super::*;
use crate::finding::Status;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn listen(pid: u32, local: &str, port: u16) -> Endpoint {
    Endpoint {
        protocol: Protocol::Tcp,
        local: ip(local),
        local_port: port,
        remote: None,
        state: 2,
        pid,
    }
}

fn connection(pid: u32, remote: &str, port: u16, state: u32) -> Endpoint {
    Endpoint {
        protocol: Protocol::Tcp,
        local: ip(if remote.contains(':') {
            "2001:db8::20"
        } else {
            "192.168.1.20"
        }),
        local_port: 50000 + (port % 1000),
        remote: Some((ip(remote), port)),
        state,
        pid,
    }
}

fn udp(pid: u32, local: &str, port: u16) -> Endpoint {
    Endpoint {
        protocol: Protocol::Udp,
        state: 0,
        ..listen(pid, local, port)
    }
}

fn process(pid: u32, name: &str, path: &str, signature: Signed) -> Process {
    Process {
        pid,
        name: Some(name.to_string()),
        path: (!path.is_empty()).then(|| path.to_string()),
        services: Vec::new(),
        signature,
    }
}

fn take(endpoints: Vec<Endpoint>, processes: Vec<Process>) -> Snapshot {
    Snapshot {
        endpoints,
        processes,
        missing: Vec::new(),
    }
}

fn valid() -> Signed {
    Signed::Valid(Some("Example Ltd".to_string()))
}

fn program<'a>(programs: &'a [Program], name: &str) -> &'a Program {
    programs
        .iter()
        .find(|p| p.name == name)
        .unwrap_or_else(|| panic!("no {name}"))
}

#[test]
fn groups_by_program_and_says_who_could_reach_it() {
    let (verdict, findings, programs) = build(&take(
        vec![
            listen(10, "127.0.0.1", 3306),
            listen(10, "0.0.0.0", 443),
            listen(10, "192.168.1.20", 3389),
            listen(11, "::", 8080),
            listen(11, "::1", 9000),
            connection(10, "203.0.113.5", 443, 5),
            connection(11, "2001:db8::9", 22, 11),
            udp(11, "0.0.0.0", 5353),
        ],
        vec![
            process(10, "app.exe", r"C:\Program Files\App\app.exe", valid()),
            process(11, "app.exe", r"C:\Program Files\App\app.exe", valid()),
        ],
    ));
    assert_eq!(verdict.status, Status::Info);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].summary, "1 program, 2 TCP connections");
    let counts: Vec<&str> = findings[0]
        .details
        .iter()
        .map(|d| d.value.as_str())
        .collect();
    assert_eq!(counts, ["1", "5", "1", "2", "1"]);
    let app = program(&programs, "app.exe");
    assert_eq!(app.pids, [10, 11]);
    let reach: Vec<_> = app
        .listening
        .iter()
        .map(|row| (row.local_port, row.reach.as_deref().unwrap()))
        .collect();
    assert_eq!(
        reach,
        [
            (443, "All interfaces"),
            (3306, "This PC only"),
            (3389, "One interface"),
            (8080, "All interfaces"),
            (9000, "This PC only"),
            (5353, "All interfaces"),
        ]
    );
    assert_eq!(app.listening[2].usual.as_deref(), Some("Remote Desktop"));
    assert!(app.listening[5].state.is_empty());
    assert_eq!(app.connected.len(), 2);
    let web = app
        .connected
        .iter()
        .find(|row| row.remote_port == Some(443))
        .unwrap();
    assert_eq!(web.state, "Established");
    assert_eq!(web.usual.as_deref(), Some("Encrypted web (HTTPS)"));
    assert!(web.lookup);
}

#[test]
fn a_shell_warns_only_when_it_reaches_another_computer() {
    let shell = |endpoint| {
        build(&take(
            vec![endpoint],
            vec![process(5, "PowerShell.exe", "", Signed::Windows)],
        ))
    };
    for endpoint in [
        connection(5, "203.0.113.5", 4444, 5),
        connection(5, "203.0.113.5", 4444, 3),
        listen(5, "0.0.0.0", 4444),
    ] {
        let (verdict, findings, programs) = shell(endpoint);
        assert_eq!(verdict.status, Status::Warning);
        assert!(programs[0].warned);
        assert!(
            findings[0]
                .note
                .as_deref()
                .unwrap()
                .contains("does not show")
        );
    }
    for endpoint in [
        connection(5, "127.0.0.1", 4444, 5),
        connection(5, "203.0.113.5", 443, 11),
        listen(5, "127.0.0.1", 4444),
        udp(5, "0.0.0.0", 4444),
    ] {
        assert_eq!(shell(endpoint).0.status, Status::Info);
    }
}

#[test]
fn a_passing_folder_warns_only_without_a_valid_signature() {
    let path = r"C:\Users\someone\AppData\Local\Temp\tool.exe";
    let status = |signature, path: &str| {
        build(&take(
            vec![listen(5, "0.0.0.0", 8000)],
            vec![process(5, "tool.exe", path, signature)],
        ))
        .0
        .status
    };
    assert_eq!(status(Signed::Unsigned, path), Status::Warning);
    assert_eq!(
        status(Signed::Invalid("changed".to_string()), path),
        Status::Warning
    );
    assert_eq!(status(valid(), path), Status::Info);
    assert_eq!(
        status(Signed::Unavailable("not read".to_string()), path),
        Status::Info
    );
    // Unsigned elsewhere is not a warning by itself.
    assert_eq!(status(Signed::Unsigned, r"C:\Tools\tool.exe"), Status::Info);
}

#[test]
fn service_hosts_stay_apart_and_missing_details_are_said() {
    let mut first = process(20, "svchost.exe", "", Signed::Unavailable("x".to_string()));
    first.services = vec!["DNS Client".to_string()];
    let mut second = first.clone();
    second.pid = 21;
    second.services = vec!["Windows Update".to_string()];
    let ended = Process {
        name: None,
        ..process(30, "", "", Signed::Unavailable("x".to_string()))
    };
    let mut snapshot = take(
        vec![
            udp(20, "0.0.0.0", 5353),
            udp(21, "0.0.0.0", 500),
            listen(30, "0.0.0.0", 9),
        ],
        vec![first, second, ended],
    );
    snapshot.missing = vec!["IPv6 UDP".to_string()];
    let (verdict, _, programs) = build(&snapshot);
    assert_eq!(verdict.status, Status::Limited);
    assert_eq!(programs.len(), 3);
    assert_eq!(program(&programs, "Process 30, which had ended").pids, [30]);
}

#[test]
fn handles_a_very_large_snapshot() {
    let endpoints = (0..20_000u32)
        .map(|n| connection(100 + n % 200, "203.0.113.5", (n % 60000) as u16, 5))
        .collect();
    let processes = (100..300)
        .map(|pid| process(pid, &format!("p{pid}.exe"), "", valid()))
        .collect();
    let (_, _, programs) = build(&take(endpoints, processes));
    assert_eq!(programs.len(), 200);
    assert_eq!(
        programs.iter().map(|p| p.connected.len()).sum::<usize>(),
        20_000
    );
}

#[cfg(windows)]
#[test]
fn reads_sockets_opened_here_over_both_address_families() {
    use std::net::{TcpListener, TcpStream, UdpSocket};

    for address in ["127.0.0.1:0", "[::1]:0"] {
        let listener = TcpListener::bind(address).unwrap();
        let port = listener.local_addr().unwrap().port();
        let _one = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _two = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let datagram = UdpSocket::bind(address).unwrap();
        let udp_port = datagram.local_addr().unwrap().port();

        let (snapshot, _) = super::reader::snapshot();
        let mine: Vec<&Endpoint> = snapshot
            .endpoints
            .iter()
            .filter(|e| e.pid == std::process::id())
            .collect();
        assert!(
            mine.iter()
                .any(|e| e.local_port == port && e.remote.is_none())
        );
        assert!(
            mine.iter()
                .filter(|e| e.remote.is_some_and(|(_, to)| to == port))
                .count()
                >= 2
        );
        assert!(
            mine.iter()
                .any(|e| e.protocol == Protocol::Udp && e.local_port == udp_port)
        );
        let me = snapshot
            .processes
            .iter()
            .find(|p| p.pid == std::process::id())
            .unwrap();
        assert!(me.path.is_some() && me.name.is_some());
        // The test program is not signed.
        assert_eq!(me.signature, Signed::Unsigned);
    }
}

#[cfg(windows)]
#[test]
fn tells_signed_and_unreadable_programs_apart() {
    use super::reader::signed;

    let windows = std::env::var("SystemRoot").unwrap();
    assert!(matches!(
        signed(&format!(r"{windows}\explorer.exe")),
        Signed::Valid(_) | Signed::Windows
    ));
    assert!(matches!(
        signed(r"\\server\share\tool.exe"),
        Signed::Unavailable(_)
    ));
    assert!(matches!(
        signed(r"C:\no\such\file.exe"),
        Signed::Unavailable(_)
    ));
    // A file another program holds closed to readers cannot be checked, which is not "unsigned".
    let held = std::env::temp_dir().join("tenax-held-test.exe");
    let lock = std::os::windows::fs::OpenOptionsExt::share_mode(
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true),
        0,
    )
    .open(&held)
    .unwrap();
    let result = signed(held.to_str().unwrap());
    drop(lock);
    let _ = std::fs::remove_file(&held);
    assert!(matches!(result, Signed::Unavailable(_)), "{result:?}");
}

// Writes the report for made-up programs, used to show the page without real connections.
#[test]
#[ignore = "writes a sample report"]
fn writes_a_sample_report() {
    let Ok(path) = std::env::var("SAMPLE_REPORT") else {
        return;
    };
    let mut host = process(
        900,
        "svchost.exe",
        r"C:\Windows\System32\svchost.exe",
        Signed::Windows,
    );
    host.services = vec!["DNS Client".to_string()];
    let mut endpoints = vec![
        listen(100, "127.0.0.1", 9222),
        connection(100, "203.0.113.10", 443, 5),
        connection(100, "203.0.113.11", 443, 5),
        connection(100, "2001:db8::44", 443, 11),
        udp(100, "0.0.0.0", 5353),
        connection(200, "198.51.100.7", 4444, 5),
        listen(300, "0.0.0.0", 8000),
        listen(400, "0.0.0.0", 3389),
        listen(400, "::", 445),
        udp(900, "0.0.0.0", 5355),
        udp(900, "::", 5355),
    ];
    for n in 0..300 {
        endpoints.push(connection(100, "203.0.113.20", 1000 + n, 11));
    }
    let processes = vec![
        process(
            100,
            "browser.exe",
            r"C:\Program Files\Browser\browser.exe",
            valid(),
        ),
        process(
            200,
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Signed::Windows,
        ),
        process(
            300,
            "helper.exe",
            r"C:\Users\sample\Downloads\helper.exe",
            Signed::Unsigned,
        ),
        process(
            400,
            "System",
            "",
            Signed::Unavailable("Windows did not give its location".to_string()),
        ),
        host,
    ];
    let (verdict, findings, programs) = build(&take(endpoints, processes));
    let report = ConnectionReport {
        verdict,
        findings,
        programs,
    };
    std::fs::write(path, serde_json::to_string(&report).unwrap()).unwrap();
}

#[cfg(windows)]
#[test]
#[ignore = "reads this PC"]
fn reads_this_pc() {
    let started = std::time::Instant::now();
    let (snapshot, steps) = super::reader::snapshot();
    for step in &steps {
        println!(
            "{} | {} | {} | {:.0} ms",
            step.ok, step.action, step.result, step.ms
        );
    }
    let (verdict, findings, programs) = build(&snapshot);
    println!(
        "{:?} {} in {:?}",
        verdict.status,
        verdict.headline,
        started.elapsed()
    );
    println!("warnings: {}", findings.len() - 1);
    for kind in ["signed", "windows", "unsigned", "invalid", "unavailable"] {
        println!(
            "{kind}: {}",
            programs.iter().filter(|p| p.signature == kind).count()
        );
    }
    println!(
        "with services: {}",
        programs.iter().filter(|p| !p.services.is_empty()).count()
    );
}
