// TLS Certificate: connects to a server, reads the certificate it presents and explains it.
//
// Unlike Tenax's offline checks, this one connects to the server the user enters, on port 443.
// It makes a TLS handshake and nothing more: no web request is sent, nothing is downloaded and
// no redirect is followed, because the connection is closed once the certificate has been read.
// The server can see this PC's internet address, as any website can. Tenax contacts no other
// service, though Windows may contact certificate authorities while it checks.
//
// Windows decides whether the certificate is trusted, through its own secure channel (Schannel),
// so it follows the same trusted authorities as a browser, including a workplace's. If Windows
// refuses the certificate, a second handshake that checks nothing is made only to read it, so the
// problem can be explained. A certificate read that way is never treated as trusted.
//
// Only public hosts are allowed. A name is looked up first, and if any address it leads to is
// private, loopback or otherwise not public, nothing is connected to.
//
// target.rs    what may be connected to, with no network code
// session.rs   the handshake, the only network code
// cert.rs      reads a certificate into plain values
// problems.rs  works out what is wrong with a certificate Windows refused
// findings.rs  turns it all into cards, with no network code in it

mod cert;
mod chain;
mod findings;
mod hello;
mod problems;
mod session;
pub(crate) mod target;

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod tests;

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::finding::{Finding, Step, Verdict};
use chain::{Built, Revocation};
use findings::{Failed, Link, Outcome};
use problems::Trust;
use session::{Answer, Failure, Stage};
use target::PORT;

// How many of a name's addresses are tried before giving up on reaching it.
const MAX_ADDRESSES: usize = 2;
// The longest a whole check may take.
const CHECK_LIMIT: Duration = Duration::from_secs(30);

// Counts the checks. Starting or cancelling one makes every earlier one unwanted.
static CURRENT: AtomicU64 = AtomicU64::new(0);

// Says when one check should stop.
#[derive(Clone, Copy)]
struct Stop {
    mine: u64,
    deadline: Instant,
}

impl Stop {
    fn reason(&self) -> Option<String> {
        if let Err(off) = crate::network::require() {
            Some(off)
        } else if CURRENT.load(Ordering::SeqCst) != self.mine {
            Some("The check was cancelled.".to_string())
        } else if Instant::now() >= self.deadline {
            Some(format!(
                "The check took longer than {} seconds, so it was stopped.",
                CHECK_LIMIT.as_secs()
            ))
        } else {
            None
        }
    }
}

// Waits for the work only while it is wanted. A request Windows is making cannot be interrupted,
// so work that is given up on finishes by itself and its result is thrown away.
fn wait<T: Send + 'static>(
    stop: impl Fn() -> Option<String>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let _ = send.send(work());
    });
    loop {
        match receive.recv_timeout(Duration::from_millis(100)) {
            Ok(result) => return Ok(result),
            Err(RecvTimeoutError::Timeout) => {
                if let Some(reason) = stop() {
                    return Err(reason);
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err("Tenax could not check this certificate.".to_string());
            }
        }
    }
}

#[derive(Serialize)]
pub struct TlsReport {
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    // The host name and the address connected to, to hand to another tool. No name is given when an
    // address was typed.
    pub host: Option<String>,
    pub address: Option<String>,
}

// What is needed from the outside: looking a name up, and making a handshake. Windows does both
// for real. The tests use a fake one.
pub trait Transport {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String>;
    // With `verify` on, Windows checks the certificate and refuses one it does not trust. With it
    // off, the certificate is only read.
    fn handshake(&self, addr: SocketAddr, host: &str, verify: bool) -> Result<Answer, Failure>;
    // The chain Windows builds from what the server sent. `online` lets it check revocation.
    fn chain(&self, answer: &Answer, online: bool) -> Result<Built, String>;
}

#[cfg(windows)]
struct Windows(Stop);

#[cfg(windows)]
impl Transport for Windows {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        use std::net::ToSocketAddrs;
        // No step starts once network access has been turned off.
        crate::network::require()?;
        (host, PORT)
            .to_socket_addrs()
            .map(|found| found.map(|addr| addr.ip()).collect())
            .map_err(|error| error.to_string())
    }

    fn handshake(&self, addr: SocketAddr, host: &str, verify: bool) -> Result<Answer, Failure> {
        // No connection starts once network access has been turned off.
        crate::network::require().map_err(|text| Failure {
            stage: Stage::Connect,
            code: None,
            text,
        })?;
        session::handshake(addr, host, verify, &|| self.0.reason())
    }

    fn chain(&self, answer: &Answer, online: bool) -> Result<Built, String> {
        crate::network::require()?;
        if let Some(reason) = self.0.reason() {
            return Err(reason);
        }
        chain::build(&answer.certificate, &answer.sent, online)
    }
}

// Reads the chain for a certificate that was reached, and records what was done.
fn link(transport: &dyn Transport, answer: &Answer, online: bool, steps: &mut Vec<Step>) -> Link {
    let started = Instant::now();
    let (action, plain, method) = if online {
        (
            "Checked whether it has been revoked",
            "Asked Windows to build the chain and find out whether any certificate in it has been withdrawn",
            "Windows CertGetCertificateChain with online revocation checking. Windows may contact the certificate authorities' revocation services",
        )
    } else {
        (
            "Built the chain without checking it",
            "Asked Windows to link the certificates it already has. Revocation is not checked for a certificate that is not trusted",
            "Windows CertGetCertificateChain using only what this PC already holds",
        )
    };
    let built = transport.chain(answer, online);
    let revocation = match &built {
        Ok(built) => built.revocation,
        Err(_) if online => Revocation::Unknown,
        Err(_) => Revocation::NotChecked,
    };
    let result = match (&built, revocation) {
        (Err(text), _) => text.clone(),
        (_, Revocation::Good) => "Not revoked".to_string(),
        (_, Revocation::Revoked) => "Revoked".to_string(),
        (_, Revocation::Unknown) => "Could not find out".to_string(),
        (_, Revocation::NotChecked) => "Chain built".to_string(),
    };
    steps.push(match built {
        Ok(_) => Step::new(action, plain, method, result, started),
        Err(_) => failed_step(action, plain, method, result, started),
    });
    let read = |certificates: &[Vec<u8>]| {
        certificates
            .iter()
            .filter_map(|der| cert::read(der).ok())
            .collect()
    };
    Link {
        connection: answer.connection,
        sent: read(&answer.sent),
        built: built
            .map(|built| read(&built.certificates))
            .unwrap_or_default(),
        revocation,
    }
}

fn failed_step(action: &str, plain: &str, method: &str, result: String, started: Instant) -> Step {
    Step {
        ok: false,
        ..Step::new(action, plain, method, result, started)
    }
}

// Runs the whole check. `now` is the time in unix seconds the certificate is judged against.
// An Err is a refusal before anything was connected to, such as a private address.
fn run(transport: &dyn Transport, input: &str, now: i64) -> Result<TlsReport, String> {
    let mut steps = Vec::new();

    let started = Instant::now();
    let target = target::parse(input)?;
    steps.push(Step::new(
        "Prepared the host name",
        "Cleaned up what you entered before connecting",
        "Took the host out of a pasted web address, wrote international names in their ASCII form, checked the port is 443 and checked the name",
        format!("Checking {}", target.host),
        started,
    ));

    // Looking the name up. An address that was typed needs no lookup.
    let started = Instant::now();
    let mut addresses = match target.ip {
        Some(ip) => vec![ip],
        None => match transport.resolve(&target.host) {
            Ok(found) => found,
            Err(text) => {
                steps.push(failed_step(
                    "Looked up the server's address",
                    "Asked this PC for the address behind the name",
                    "Windows name lookup (getaddrinfo), the same one a browser uses",
                    "The name could not be found".to_string(),
                    started,
                ));
                let outcome = Outcome::Failed(Failed::NotFound { text });
                return Ok(finish(&target.host, None, &outcome, now, steps));
            }
        },
    };
    addresses.dedup();
    if target.ip.is_none() {
        steps.push(Step::new(
            "Looked up the server's address",
            "Asked this PC for the address behind the name",
            "Windows name lookup (getaddrinfo), the same one a browser uses",
            format!(
                "{} found",
                crate::finding::count_of(addresses.len(), "address")
            ),
            started,
        ));
    }

    // Every address must be public, including the ones a name led to.
    let started = Instant::now();
    target::check_addresses(&target.host, &addresses)?;
    steps.push(Step::new(
        "Checked the addresses are public",
        "Made sure the server is on the public internet, and not on a private network or this PC",
        "Checked every address against the private, loopback, link-local and reserved ranges",
        "All public".to_string(),
        started,
    ));

    // The first handshake lets Windows check the certificate. It moves on to the next address
    // only when a server cannot be reached at all.
    let started = Instant::now();
    let method = "TLS handshake through Windows (Schannel), certificate checked against the Windows trust store, port 443, no web request";
    let mut unreachable = None;
    let mut reached = None;
    for ip in addresses.iter().take(MAX_ADDRESSES) {
        let addr = SocketAddr::new(*ip, PORT);
        match transport.handshake(addr, &target.host, true) {
            Err(failure) if failure.stage == Stage::Connect => unreachable = Some((*ip, failure)),
            result => {
                reached = Some((addr, result));
                break;
            }
        }
    }

    let (addr, strict) = match reached {
        Some(reached) => reached,
        None => {
            let (ip, failure) = unreachable.expect("at least one address was tried");
            steps.push(failed_step(
                "Connected to the server",
                "Tried to reach the server",
                method,
                failure.text.clone(),
                started,
            ));
            let outcome = Outcome::Failed(Failed::Unreachable {
                code: failure.code,
                text: failure.text,
            });
            return Ok(finish(&target.host, Some(ip), &outcome, now, steps));
        }
    };
    let address = Some(addr.ip());

    let outcome = match strict {
        Ok(answer) => {
            steps.push(Step::new(
                "Asked Windows to check the certificate",
                "Connected to the server and let Windows decide whether to trust its certificate",
                method,
                "Windows accepted the certificate".to_string(),
                started,
            ));
            Outcome::Reached {
                trust: Trust::Trusted,
                cert: cert::read(&answer.certificate),
                link: link(transport, &answer, true, &mut steps),
            }
        }
        Err(refused) => {
            steps.push(failed_step(
                "Asked Windows to check the certificate",
                "Connected to the server and let Windows decide whether to trust its certificate",
                method,
                refused.text.clone(),
                started,
            ));

            // A second handshake that checks nothing, only to read what the server presented.
            let started = Instant::now();
            let method = "TLS handshake through Windows (Schannel) with certificate checks switched off, port 443, no web request. Used only to read the certificate";
            match transport.handshake(addr, &target.host, false) {
                Ok(answer) => {
                    steps.push(Step::new(
                        "Read the certificate without trusting it",
                        "Connected again only to read the certificate, so the problem can be explained. It is still not trusted",
                        method,
                        "Certificate read".to_string(),
                        started,
                    ));
                    Outcome::Reached {
                        trust: Trust::NotTrusted {
                            code: refused.code,
                            text: refused.text,
                        },
                        cert: cert::read(&answer.certificate),
                        link: link(transport, &answer, false, &mut steps),
                    }
                }
                Err(_) => {
                    steps.push(failed_step(
                        "Read the certificate without trusting it",
                        "Connected again only to read the certificate",
                        method,
                        "No certificate could be read".to_string(),
                        started,
                    ));
                    Outcome::Failed(Failed::Handshake {
                        code: refused.code,
                        text: refused.text,
                    })
                }
            }
        }
    };

    Ok(finish(&target.host, address, &outcome, now, steps))
}

// Builds the report and gives the first card the steps for the whole check.
fn finish(
    host: &str,
    address: Option<IpAddr>,
    outcome: &Outcome,
    now: i64,
    steps: Vec<Step>,
) -> TlsReport {
    let (verdict, mut findings) = findings::build(host, address, outcome, now);
    if let Some(first) = findings.first_mut() {
        first.steps = steps;
    }
    TlsReport {
        verdict,
        findings,
        host: host.parse::<IpAddr>().is_err().then(|| host.to_string()),
        address: address.map(|ip| ip.to_string()),
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

// Called from the interface with invoke("check_tls", { host }).
// It connects to the host, only when asked. It runs on a worker thread, since a slow server can
// take several seconds, and it refuses private addresses before anything is connected to.
#[cfg(windows)]
#[tauri::command]
pub async fn check_tls(host: String) -> Result<TlsReport, String> {
    crate::network::require()?;
    // A name that cannot be used is refused first, without a thread or a lookup.
    target::parse(&host)?;
    let stop = Stop {
        mine: CURRENT.fetch_add(1, Ordering::SeqCst) + 1,
        deadline: Instant::now() + CHECK_LIMIT,
    };
    let task = tauri::async_runtime::spawn_blocking(move || {
        wait(
            move || stop.reason(),
            move || run(&Windows(stop), &host, unix_now()),
        )
    });
    // If network access is turned off meanwhile, this stops waiting and the result is thrown away.
    crate::network::run(task)
        .await?
        // A failure here is turned into a plain message, so the host is not repeated in it.
        .map_err(|_| "Tenax could not check this certificate.".to_string())??
}

// Called from the interface with invoke("cancel_tls"). It stops whichever check is running.
#[tauri::command]
pub fn cancel_tls() {
    CURRENT.fetch_add(1, Ordering::SeqCst);
}

#[cfg(not(windows))]
#[tauri::command]
pub async fn check_tls(_host: String) -> Result<TlsReport, String> {
    Err("This check only runs on Windows.".to_string())
}
