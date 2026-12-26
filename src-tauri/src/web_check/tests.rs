// Website Security is tested three ways: the addresses and the cards with made-up replies, the
// request itself against a server on this PC, and, only when asked for, against real websites.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::time::{Duration, Instant};

use url::Url;

use super::address::{parse, shown};
use super::csp::{Policy, weaknesses};
use super::fetch::{Cookie, MAX_BODY, Problem, Reply, Transport, Web, send};
use super::{OTHER_SITE, WebReport, run};
use crate::finding::{Finding, Status};
use crate::network::tests::ONE_AT_A_TIME;

// =========================
// Addresses
// =========================

#[test]
fn keeps_only_the_home_page_unless_the_page_is_asked_for() {
    let typed = "http://name:secret@Example.com:80/reset/abc?token=123#part";
    assert_eq!(
        parse(typed, false).unwrap().as_str(),
        "https://example.com/"
    );
    assert_eq!(
        parse(typed, true).unwrap().as_str(),
        "https://example.com/reset/abc?token=123"
    );
    assert_eq!(
        parse("example.com", false).unwrap().as_str(),
        "https://example.com/"
    );
    assert_eq!(
        shown(&parse(typed, true).unwrap()),
        "https://example.com/reset/abc?…"
    );
}

#[test]
fn refuses_what_is_not_a_website() {
    for typed in [
        "",
        "two words",
        "ftp://example.com",
        "https://example.com:8080",
        "https://",
    ] {
        assert!(parse(typed, false).is_err(), "{typed}");
    }
    assert!(parse(&"a".repeat(3000), false).is_err());
}

#[test]
fn refuses_addresses_that_are_not_public() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
    crate::network::set_network_access(true);
    let web = Web {
        deadline: Instant::now() + Duration::from_secs(10),
    };
    for address in [
        "https://127.0.0.1/",
        "https://localhost/",
        "https://10.0.0.1/",
        "https://192.168.1.1/",
        "https://169.254.169.254/",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://2130706433/",
    ] {
        let result =
            tauri::async_runtime::block_on(web.get(&Url::parse(address).unwrap(), None, false));
        assert!(matches!(result, Err(Problem::Refused(_))), "{address}");
    }
}

// =========================
// Cookies and policies
// =========================

#[test]
fn reads_a_cookie_without_its_value() {
    let cookie =
        Cookie::read("sid=SECRET123; Path=/; Secure; httponly; SameSite=Strict; Domain=a.com")
            .unwrap();
    assert!(cookie.secure && cookie.http_only && cookie.domain && cookie.root_path);
    assert_eq!(cookie.same_site.as_deref(), Some("Strict"));
    assert!(!format!("{cookie:?}").contains("SECRET123"));
    assert_eq!(Cookie::read("no-equals-sign"), None);
    assert_eq!(Cookie::read("=value"), None);
}

fn weak(policy: &str) -> usize {
    Policy::read(policy)
        .scripts()
        .map_or(0, |sources| weaknesses(sources).len())
}

#[test]
fn knows_which_script_sources_are_weak() {
    assert_eq!(weak("default-src 'self'"), 0);
    assert_eq!(weak("script-src 'self' 'unsafe-inline'"), 1);
    assert_eq!(weak("script-src 'unsafe-inline' 'nonce-abc'"), 0);
    assert_eq!(weak("script-src 'nonce-a' 'strict-dynamic' https:"), 0);
    assert_eq!(weak("script-src * 'unsafe-eval' 'unsafe-inline'"), 3);
    // Only the first of a repeated directive counts.
    assert_eq!(weak("script-src 'self'; script-src *"), 0);
}

// =========================
// Cards from made-up replies
// =========================

// Replies by address. The request naming another website is the address with " cors" after it.
struct Fake(HashMap<String, Result<Reply, Problem>>);

impl Transport for Fake {
    async fn get(
        &self,
        url: &Url,
        origin: Option<&str>,
        _read_body: bool,
    ) -> Result<Reply, Problem> {
        let key = match origin {
            Some(_) => format!("{url} cors"),
            None => url.to_string(),
        };
        self.0
            .get(&key)
            .cloned()
            .unwrap_or(Err(Problem::Unreachable))
    }
}

fn reply(status: u16, headers: &[(&str, &str)]) -> Reply {
    Reply {
        status,
        headers: headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect(),
        ..Reply::default()
    }
}

const SAFE: [(&str, &str); 4] = [
    (
        "strict-transport-security",
        "max-age=63072000; includeSubDomains",
    ),
    (
        "content-security-policy",
        "default-src 'self'; frame-ancestors 'none'; base-uri 'self'",
    ),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
];

const HOME: &str = "https://example.com/";
const PLAIN: &str = "http://example.com/";

fn check(replies: Vec<(&str, Result<Reply, Problem>)>) -> WebReport {
    let fake = Fake(
        replies
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    );
    let start = parse("example.com", false).unwrap();
    tauri::async_runtime::block_on(run(&fake, start, false)).unwrap()
}

// A site whose https page sends these headers and whose http address redirects.
fn site(headers: &[(&str, &str)]) -> WebReport {
    check(vec![
        (HOME, Ok(reply(200, headers))),
        ("https://example.com/ cors", Ok(reply(200, &[]))),
        (PLAIN, Ok(reply(301, &[("location", HOME)]))),
    ])
}

fn finding<'a>(report: &'a WebReport, id: &str) -> &'a Finding {
    report
        .findings
        .iter()
        .find(|finding| finding.id == id)
        .unwrap_or_else(|| panic!("no {id} card"))
}

#[test]
fn a_well_set_up_site_has_no_warnings_and_is_not_called_safe() {
    let report = site(&SAFE);
    assert_eq!(report.verdict.status, Status::Ok);
    assert!(report.verdict.detail.contains("does not mean"));
    for id in ["https", "hsts", "csp", "framing", "sniffing", "referrer"] {
        assert_eq!(finding(&report, id).status, Status::Ok, "{id}");
    }
    assert_eq!(finding(&report, "requests").summary, "3 requests");
    assert_eq!(finding(&report, "page").steps.len(), 3);
}

#[test]
fn missing_safeguards_are_warnings_and_never_called_attacks() {
    let report = site(&[]);
    assert_eq!(report.verdict.status, Status::Warning);
    for id in ["hsts", "csp", "framing", "sniffing"] {
        let card = finding(&report, id);
        assert_eq!(card.status, Status::Warning, "{id}");
        assert_eq!(
            card.details.as_slice()[0].value,
            "Missing safeguard",
            "{id}"
        );
    }
    assert_eq!(finding(&report, "referrer").status, Status::Info);
}

#[test]
fn weak_and_conflicting_settings() {
    let report = site(&[
        ("strict-transport-security", "max-age=300"),
        ("content-security-policy", "script-src * 'unsafe-inline'"),
        ("x-frame-options", "DENY"),
        ("x-frame-options", "ALLOWALL"),
        ("x-content-type-options", "sniff"),
        ("referrer-policy", "no-referrer, unsafe-url"),
        ("server", "nginx/1.2.3"),
    ]);
    assert_eq!(finding(&report, "hsts").summary, "Set for a short time");
    assert_eq!(finding(&report, "csp").summary, "Set, but weak for scripts");
    assert_eq!(finding(&report, "framing").summary, "Conflicting values");
    assert_eq!(finding(&report, "sniffing").status, Status::Warning);
    assert_eq!(finding(&report, "referrer").status, Status::Warning);
    assert_eq!(finding(&report, "disclosure").status, Status::Warning);
}

#[test]
fn malformed_values_do_not_pass() {
    let report = site(&[
        ("strict-transport-security", "max-age=forever"),
        ("content-security-policy", ";;;"),
    ]);
    assert_eq!(finding(&report, "hsts").summary, "Cannot be read");
    assert_eq!(finding(&report, "csp").status, Status::Warning);
}

#[test]
fn a_second_strict_policy_covers_a_weak_one() {
    let report = site(&[(
        "content-security-policy",
        "script-src * 'unsafe-inline', script-src 'self'",
    )]);
    assert_eq!(finding(&report, "csp").status, Status::Ok);
}

#[test]
fn a_policy_in_the_page_counts_but_cannot_stop_framing() {
    let mut page = reply(200, &[]);
    page.body = Some(
        "<html><head><meta http-equiv=\"Content-Security-Policy\" \
         content=\"default-src 'self'; frame-ancestors 'none'\"></head></html>"
            .to_string(),
    );
    let report = check(vec![(HOME, Ok(page))]);
    assert_eq!(finding(&report, "csp").status, Status::Ok);
    assert_eq!(finding(&report, "framing").summary, "Not set");
}

#[test]
fn cookies_are_judged_by_their_flags() {
    let mut page = reply(200, &SAFE);
    page.cookies = ["sessionid=1; Path=/", "theme=2; Secure; HttpOnly"]
        .iter()
        .filter_map(|header| Cookie::read(header))
        .collect();
    let report = check(vec![(HOME, Ok(page))]);
    let card = finding(&report, "cookies");
    assert_eq!(card.summary, "1 cookie with weak protection");
    assert_eq!(card.status, Status::Warning);
}

#[test]
fn cross_origin_settings_are_only_a_warning_with_sign_ins() {
    let cors = |headers: &[(&str, &str)]| {
        let report = check(vec![
            (HOME, Ok(reply(200, &SAFE))),
            ("https://example.com/ cors", Ok(reply(200, headers))),
        ]);
        finding(&report, "cors").status
    };
    let any = ("access-control-allow-origin", "*");
    let echo = ("access-control-allow-origin", OTHER_SITE);
    let credentials = ("access-control-allow-credentials", "true");
    assert_eq!(cors(&[any]), Status::Info);
    assert_eq!(cors(&[echo]), Status::Info);
    assert_eq!(cors(&[any, credentials]), Status::Warning);
    assert_eq!(cors(&[echo, credentials]), Status::Warning);
}

#[test]
fn plain_http_that_serves_a_page_is_an_observed_problem() {
    let report = check(vec![
        (HOME, Ok(reply(200, &SAFE))),
        (PLAIN, Ok(reply(200, &[]))),
    ]);
    assert_eq!(finding(&report, "https").status, Status::Risk);
    assert_eq!(report.verdict.status, Status::Risk);
}

#[test]
fn https_that_redirects_to_http_is_not_followed() {
    let report = check(vec![(HOME, Ok(reply(302, &[("location", PLAIN)])))]);
    assert_eq!(report.verdict.status, Status::Risk);
    assert!(report.verdict.detail.contains("plain http"));
    // The https request and the one over http. The downgrade itself is not requested over https.
    assert_eq!(finding(&report, "requests").summary, "2 requests");
}

#[test]
fn hsts_counts_from_any_reply_of_the_same_website_only() {
    let report = |next: &str| {
        check(vec![
            (HOME, Ok(reply(302, &[("location", next)]))),
            (next, Ok(reply(200, &SAFE))),
        ])
    };
    let same = report("https://example.com/en/");
    assert_eq!(finding(&same, "hsts").status, Status::Ok);
    let other = report("https://www.example.com/");
    assert_eq!(finding(&other, "hsts").summary, "Not set");
}

#[test]
fn redirects_stop_after_a_limit() {
    let report = check(vec![(HOME, Ok(reply(302, &[("location", "/")])))]);
    assert_eq!(report.verdict.status, Status::Unknown);
    assert!(report.verdict.detail.contains("Too many redirects"));
}

#[test]
fn a_redirect_to_a_refused_address_ends_with_the_reason() {
    let report = check(vec![
        (
            HOME,
            Ok(reply(302, &[("location", "https://inside.example/")])),
        ),
        (
            "https://inside.example/",
            Err(Problem::Refused("Not a public address.".to_string())),
        ),
    ]);
    assert_eq!(report.verdict.status, Status::Unknown);
    assert!(report.verdict.detail.contains("Not a public address"));
}

#[test]
fn a_blocking_page_is_not_judged_as_the_site() {
    let report = check(vec![(HOME, Ok(reply(403, &SAFE)))]);
    assert_eq!(report.verdict.status, Status::Limited);
    assert_eq!(finding(&report, "cors").status, Status::Unknown);
}

#[test]
fn says_why_a_page_could_not_be_read() {
    for (problem, words) in [
        (Problem::Certificate, "certificate"),
        (Problem::TimedOut, "in time"),
        (Problem::OutOfTime, "out of time"),
        (Problem::NotFound, "found"),
        (Problem::Failed, "could not be read"),
    ] {
        let report = check(vec![(HOME, Err(problem))]);
        assert_eq!(report.verdict.status, Status::Unknown);
        assert!(report.verdict.detail.contains(words), "{words}");
    }
}

// =========================
// The request itself, against a server on this PC
// =========================

// Answers one connection with `answer`, or with nothing for a while when it is empty.
fn server(answer: Vec<u8>) -> (Url, SocketAddr, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let thread = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0; 2048];
        let length = stream.read(&mut request).unwrap();
        if answer.is_empty() {
            std::thread::sleep(Duration::from_secs(2));
        } else {
            let _ = stream.write_all(&answer);
        }
        String::from_utf8_lossy(&request[..length]).into_owned()
    });
    let url = Url::parse(&format!("http://{address}/")).unwrap();
    (url, address, thread)
}

fn ask(url: &Url, address: SocketAddr, origin: Option<&str>) -> Result<Reply, Problem> {
    tauri::async_runtime::block_on(send(
        url,
        "127.0.0.1",
        &[address],
        Duration::from_millis(800),
        origin,
        true,
    ))
}

fn answer(head: &str, body: &[u8]) -> Vec<u8> {
    let mut all = format!("HTTP/1.1 {head}\r\nConnection: close\r\n\r\n").into_bytes();
    all.extend_from_slice(body);
    all
}

#[test]
fn does_not_follow_redirects_or_send_cookies() {
    let (url, address, thread) = server(answer(
        "302 Found\r\nLocation: http://192.0.2.1/\r\nSet-Cookie: a=SECRET",
        b"",
    ));
    let reply = ask(&url, address, Some(OTHER_SITE)).unwrap();
    assert_eq!(reply.status, 302);
    assert_eq!(reply.cookies.len(), 1);
    assert!(!format!("{reply:?}").contains("SECRET"));
    let request = thread.join().unwrap().to_ascii_lowercase();
    assert!(request.contains("origin: https://tenax-check.invalid"));
    assert!(request.contains("user-agent: tenax"));
    assert!(!request.contains("cookie:") && !request.contains("authorization:"));
}

#[test]
fn reads_only_the_start_of_a_very_large_page() {
    let body = vec![b'a'; MAX_BODY * 3];
    let (url, address, _thread) = server(answer("200 OK\r\nContent-Type: text/html", &body));
    let reply = ask(&url, address, None).unwrap();
    assert!(reply.cut_short);
    assert_eq!(reply.body.unwrap().len(), MAX_BODY);
}

#[test]
fn gives_up_on_a_silent_or_broken_server() {
    let (url, address, _thread) = server(Vec::new());
    assert_eq!(ask(&url, address, None).unwrap_err(), Problem::TimedOut);
    let (url, address, _thread) = server(b"not a web reply\r\n\r\n".to_vec());
    assert_eq!(ask(&url, address, None).unwrap_err(), Problem::Failed);
}

#[test]
fn cancelling_drops_the_request() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
    crate::network::set_network_access(true);
    let (url, address, _thread) = server(Vec::new());
    let cancel = Arc::new(AtomicBool::new(false));
    let pressed = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        pressed.store(true, Ordering::SeqCst);
        crate::network::wake_waiting();
    });
    let started = Instant::now();
    let addresses = [address];
    let result = tauri::async_runtime::block_on(crate::network::run_unless(
        move || {
            cancel
                .load(Ordering::SeqCst)
                .then(|| "cancelled".to_string())
        },
        send(
            &url,
            "127.0.0.1",
            &addresses,
            Duration::from_secs(10),
            None,
            false,
        ),
    ));
    assert_eq!(result.err().as_deref(), Some("cancelled"));
    assert!(started.elapsed() < Duration::from_secs(1));
}

// =========================
// Real websites
// =========================

#[test]
#[ignore = "connects to real websites"]
fn checks_real_websites() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
    crate::network::set_network_access(true);
    for host in [
        "example.com",
        "github.com",
        "developer.mozilla.org",
        "http.badssl.com",
        "expired.badssl.com",
        "self-signed.badssl.com",
        "wrong.host.badssl.com",
        "no-such-name.invalid",
    ] {
        let web = Web {
            deadline: Instant::now() + Duration::from_secs(30),
        };
        let start = parse(host, false).unwrap();
        let report = tauri::async_runtime::block_on(run(&web, start, false)).unwrap();
        println!(
            "\n{host}: {:?} {} {}",
            report.verdict.status, report.verdict.headline, report.verdict.detail
        );
        for card in &report.findings {
            println!("  {:?} {}: {}", card.status, card.title, card.summary);
        }
    }
}
