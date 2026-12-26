// Turns what was found about a server's certificate into cards and an overall result.
// There is no network or Windows code here, so every case can be tested.
//
// There are three kinds of result, and they are never mixed up:
//   a valid certificate      Windows trusted it, and its details are shown
//   a certificate problem    Windows would not trust it, and each problem is explained
//   a connection failure     no certificate was read, so nothing can be said about it
// TLS Certificate describes a certificate and one connection. It does not say whether a website is
// good or safe.

use std::net::IpAddr;

use super::cert::{CertInfo, name_covers};
use super::chain::Revocation;
use super::hello::Connection;
use super::problems::{Problem, Trust, find, is_refusal};
use crate::finding::{Detail, Finding, Status, Verdict, count_of, detail};

// A certificate that ends within this many days is pointed out, or within a third of its whole
// life when that is shorter.
const EXPIRES_SOON_DAYS: i64 = 30;

// Why no certificate could be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failed {
    // The name could not be turned into an address.
    NotFound { text: String },
    // The server could not be reached.
    Unreachable { code: Option<u32>, text: String },
    // The server answered, but the secure handshake did not finish.
    Handshake { code: Option<u32>, text: String },
}

// One of these is made per check and used once, so the size of the larger one does not matter.
#[allow(clippy::large_enum_variant)]
pub enum Outcome {
    // The server was reached and sent a certificate. It may not be readable.
    Reached {
        trust: Trust,
        cert: Result<CertInfo, String>,
        link: Link,
    },
    Failed(Failed),
}

// What is known about the connection and the chain, beside the server's own certificate.
#[derive(Debug, Clone, Default)]
pub struct Link {
    pub connection: Option<Connection>,
    // What the server sent, its own certificate first.
    pub sent: Vec<CertInfo>,
    // What Windows built. Empty when it could not build one.
    pub built: Vec<CertInfo>,
    pub revocation: Revocation,
}

struct Check {
    id: &'static str,
    title: &'static str,
    checked: &'static str,
    why: &'static str,
}

const TRUST: Check = Check {
    id: "trust",
    title: "Windows trust",
    checked: "I connected to the server and asked Windows whether it trusts the certificate the server presented.",
    why: "A browser only shows a site as secure when its certificate is trusted, so this is the result that matters most.",
};

const NAMES: Check = Check {
    id: "names",
    title: "Names covered",
    checked: "I read which names the certificate says it was issued for.",
    why: "A certificate is only evidence for the names it lists. One issued for other names cannot show you have reached this one.",
};

const VALIDITY: Check = Check {
    id: "validity",
    title: "Dates",
    checked: "I read the dates the certificate is valid between.",
    why: "Certificates expire so that old or stolen ones stop working. An expired certificate is refused by browsers.",
};

const ISSUER: Check = Check {
    id: "issuer",
    title: "Subject and issuer",
    checked: "I read who the certificate was issued to and who issued it.",
    why: "The issuer is the authority that vouches for the certificate. A certificate that vouches for itself proves nothing to others.",
};

const KEY: Check = Check {
    id: "key",
    title: "Key and signature",
    checked: "I read the certificate's public key and the way it was signed.",
    why: "Short keys and old signature methods can be broken, which would let someone forge the certificate.",
};

const SESSION: Check = Check {
    id: "session",
    title: "Connection security",
    checked: "I read what the server and this PC agreed to use for this connection.",
    why: "The version and cipher suite decide how well the traffic is protected.",
};

const CHAIN: Check = Check {
    id: "chain",
    title: "Certificate chain",
    checked: "I compared the certificates the server sent with the chain Windows built from them.",
    why: "Each certificate is vouched for by the one above it, up to an authority this PC already trusts.",
};

const CONNECTION: Check = Check {
    id: "connection",
    title: "Connection",
    checked: "I tried to connect to the server and make a secure handshake.",
    why: "A certificate can only be read once the server has been reached and has started the secure handshake.",
};

fn card(
    check: &Check,
    status: Status,
    summary: String,
    action: Option<&str>,
    details: Vec<Detail>,
    note: Option<String>,
) -> Finding {
    Finding {
        id: check.id.to_string(),
        status,
        title: check.title.to_string(),
        summary,
        checked: check.checked.to_string(),
        why: check.why.to_string(),
        action: action.map(str::to_string),
        details,
        note,
        urls: Vec::new(),
        // The steps are the same for the whole check, so the first card carries them.
        steps: Vec::new(),
    }
}

// =========================
// Wording
// =========================

fn hex(code: u32) -> String {
    format!("{code:#010X}").replace("0X", "0x")
}

// What Windows said, with its code, such as "0x800B0101 · A required certificate is not within...".
fn windows_said(code: Option<u32>, text: &str) -> String {
    match code {
        Some(code) => format!("{} · {text}", hex(code)),
        None => text.to_string(),
    }
}

// A length of time in days, written for reading: "12 days", "about 3 months", "about 2 years".
fn span(days: i64) -> String {
    match days {
        0 => "less than a day".to_string(),
        1..=99 => count_of(days as usize, "day"),
        100..=547 => format!("about {}", count_of((days / 30) as usize, "month")),
        _ => format!("about {}", count_of(((days + 182) / 365) as usize, "year")),
    }
}

fn days_from(seconds: i64) -> i64 {
    seconds.div_euclid(86_400)
}

// The common name of a distinguished name such as "C=AU, O=Example, CN=Example CA".
fn common_name(name: &str) -> Option<&str> {
    name.split(", ").find_map(|part| part.strip_prefix("CN="))
}

fn problem_row(problem: Problem, cert: &CertInfo, host: &str, now: i64) -> Detail {
    let clock = " If the date or time on this PC is wrong, a valid certificate can look expired, so check it.";
    match problem {
        Problem::Expired => detail(
            "Expired",
            format!(
                "Ended {} ({})",
                if days_from(now - cert.not_after) == 0 {
                    "today".to_string()
                } else {
                    format!("{} ago", span(days_from(now - cert.not_after)))
                },
                cert.valid_until
            ),
        )
        .because(format!(
            "Certificates have an end date so that old or stolen ones stop working. After it, browsers refuse the site.{clock}"
        )),
        Problem::NotYetValid => detail(
            "Not valid yet",
            format!("Starts {}", cert.valid_from),
        )
        .because(format!(
            "The certificate's start date has not come yet, so it cannot be used.{clock}"
        )),
        Problem::ChainExpired => detail("A certificate above it has expired", "The server's own certificate is in date")
            .because(format!(
                "Windows checks every certificate between this one and the authority at the top. One of them has run out.{clock}"
            )),
        Problem::NameMismatch => detail("Issued for other names", format!("Does not list {host}")).because(format!(
            "This certificate wasn't issued for {host}. That is often a server mistake, but it can also happen when a connection is being intercepted."
        )),
        Problem::SelfSigned => detail("Signed by itself", "No authority has confirmed it").because(
            "The certificate vouches for itself, so Windows has no reason to trust it. That is common on test servers, but a public site shouldn't use one.",
        ),
        Problem::UntrustedIssuer => detail("Issuer not trusted", "Not linked to a trusted authority").because(
            "Windows couldn't trace the certificate to an authority it trusts. The server may be missing a certificate, the authority may be unknown, or the connection may be intercepted. On a managed PC, ask your IT team.",
        ),
        Problem::Revoked => detail("Revoked", "The issuer withdrew it").because(
            "The authority that issued it has cancelled it, usually because it was stolen or issued by mistake.",
        ),
        Problem::Rejected => detail("Rejected by Windows", "For a reason Tenax does not recognise").because(
            "Windows refused the certificate. The technical message is shown below.",
        ),
    }
}

fn problem_name(problem: Problem) -> &'static str {
    match problem {
        Problem::Expired => "expired",
        Problem::NotYetValid => "not valid yet",
        Problem::ChainExpired => "a certificate above it has expired",
        Problem::NameMismatch => "issued for other names",
        Problem::SelfSigned => "signed by itself",
        Problem::UntrustedIssuer => "issuer not trusted",
        Problem::Revoked => "revoked",
        Problem::Rejected => "rejected by Windows",
    }
}

// =========================
// Cards for a certificate that was read
// =========================

fn trust_card(
    host: &str,
    address: Option<IpAddr>,
    trust: &Trust,
    cert: &Result<CertInfo, String>,
    revocation: Revocation,
    now: i64,
) -> (Finding, Vec<Problem>) {
    let mut details = vec![detail("Checked name", host)];
    if let Some(address) = address {
        details.push(detail("Connected to", address.to_string()));
    }

    match trust {
        Trust::Trusted => {
            details.push(detail(
                "Decided by",
                "Windows, using the certificate authorities it trusts",
            ));
            let (status, summary, row, action) = match revocation {
                Revocation::Good => (
                    Status::Ok,
                    "Accepted by Windows",
                    "Checked, not revoked",
                    None,
                ),
                Revocation::Revoked => (
                    Status::Risk,
                    "Revoked",
                    "Revoked",
                    Some(
                        "Avoid signing in or sending personal details to this site. If you run the site, replace the certificate.",
                    ),
                ),
                Revocation::Unknown | Revocation::NotChecked => (
                    Status::Limited,
                    "Accepted, revocation not confirmed",
                    "Could not be checked",
                    Some(
                        "Try again later. The revocation service may be unavailable, or a certificate may not name one.",
                    ),
                ),
            };
            let mut revoked = detail("Revocation", row);
            if revocation == Revocation::Revoked {
                revoked = revoked.because("The authority that issued this certificate, or one above it, has cancelled it.");
            }
            details.push(revoked);
            let note = "Windows built a chain from this certificate to an authority it trusts, and confirmed it is in date and issued for this name. Authorities added by a workplace count. Windows may reuse a recent revocation answer for a while instead of asking again.";
            (
                card(
                    &TRUST,
                    status,
                    summary.to_string(),
                    action,
                    details,
                    Some(note.to_string()),
                ),
                Vec::new(),
            )
        }
        Trust::NotTrusted { code, text } => {
            let problems = match cert {
                Ok(cert) => find(cert, host, *code, now),
                Err(_) => vec![Problem::Rejected],
            };
            if let Ok(cert) = cert {
                for problem in &problems {
                    details.push(problem_row(*problem, cert, host, now));
                }
            }
            if !problems.contains(&Problem::Revoked) {
                details.push(detail(
                    "Revocation",
                    "Not checked, as it is already not trusted",
                ));
            }
            details.push(detail("Windows said", windows_said(*code, text)));

            let status = if problems.iter().any(|problem| problem.is_serious()) {
                Status::Risk
            } else {
                Status::Warning
            };
            let summary = match problems.as_slice() {
                [only] => format!("Not trusted: {}", problem_name(*only)),
                many => format!("Not trusted: {}", count_of(many.len(), "problem")),
            };
            (
                card(
                    &TRUST,
                    status,
                    summary,
                    Some("Avoid signing in or sending personal details to this site until this is fixed. If you run the site, replace or renew the certificate."),
                    details,
                    Some("Windows refused the certificate. To explain why, Tenax made a second connection that did not check the certificate and only read it. The certificate is still not trusted.".to_string()),
                ),
                problems,
            )
        }
    }
}

fn session_card(connection: Option<Connection>) -> Finding {
    let Some(connection) = connection else {
        return card(
            &SESSION,
            Status::Info,
            "Could not be read".to_string(),
            None,
            Vec::new(),
            Some("The connection was made, but Tenax could not read what was agreed.".to_string()),
        );
    };
    let mut details = vec![
        detail("TLS version", connection.version_name()),
        detail("Cipher suite", connection.cipher_name()),
    ];
    let mut add = |label: &str, value: Option<String>| {
        if let Some(value) = value {
            details.push(detail(label, value));
        }
    };
    add("Key exchange", connection.key_exchange());
    add(
        "Proof of identity",
        connection.authentication().map(str::to_string),
    );
    add("Encryption", connection.encryption().map(str::to_string));
    add("Tamper check", connection.integrity().map(str::to_string));

    let secrecy = connection.forward_secrecy();
    let (value, words) = match secrecy {
        Some(true) => ("Yes", "forward secrecy"),
        Some(false) => ("No", "no forward secrecy"),
        None => ("Could not tell", "forward secrecy unknown"),
    };
    details.push(detail("Forward secrecy", value).because(
        "With forward secrecy, traffic recorded today stays unreadable even if the server's private key is stolen later.",
    ));
    let status = match secrecy {
        Some(false) => Status::Warning,
        _ => Status::Info,
    };
    card(
        &SESSION,
        status,
        format!("{} · {words}", connection.version_name()),
        (secrecy == Some(false))
            .then_some("If you run this site, prefer cipher suites that use ECDHE, or turn on TLS 1.3."),
        details,
        Some("This is what was agreed for this one connection from this PC. It does not list every version or cipher suite the server accepts.".to_string()),
    )
}

// The name a certificate is known by.
fn short(name: &str) -> &str {
    common_name(name).unwrap_or(name)
}

// Whether the server left out a certificate needed to link its own to the authority at the top.
fn left_out(sent: &[CertInfo], built: &[CertInfo]) -> bool {
    // With no certificate above the server's own, there is no chain to find a gap in.
    let [leaf, .., top] = built else {
        return false;
    };
    let mut current = leaf;
    for _ in 0..=sent.len() {
        if current.self_signed || (top.self_signed && current.issuer == top.subject) {
            return false;
        }
        match sent
            .iter()
            .find(|other| other.subject == current.issuer && other.subject != current.subject)
        {
            Some(next) => current = next,
            None => return true,
        }
    }
    false
}

fn chain_card(link: &Link, trusted: bool) -> Finding {
    let mut details: Vec<Detail> = link
        .sent
        .iter()
        .enumerate()
        .map(|(index, cert)| detail(&format!("Server sent {}", index + 1), short(&cert.subject)))
        .collect();
    let last = link.built.len().saturating_sub(1);
    details.extend(link.built.iter().enumerate().map(|(index, cert)| {
        let root = if trusted && index == last && cert.self_signed {
            " · trusted root"
        } else {
            ""
        };
        detail(
            &format!("Windows built {}", index + 1),
            format!("{}{root}", short(&cert.subject)),
        )
    }));

    let missing = left_out(&link.sent, &link.built);
    let (status, summary) = if link.built.is_empty() {
        (
            Status::Limited,
            "Windows could not build a chain".to_string(),
        )
    } else if missing {
        (
            Status::Warning,
            "The server left out a certificate".to_string(),
        )
    } else {
        (
            Status::Info,
            format!(
                "{} sent, {} in the chain",
                link.sent.len(),
                link.built.len()
            ),
        )
    };
    let note = if missing {
        "Windows found the missing certificate itself, or had it already. Some browsers and devices cannot, and would refuse this site."
    } else {
        "The server sends its own list. Windows builds the chain from it, its own stores and, if needed, certificates it downloads. The root does not need to be sent."
    };
    card(
        &CHAIN,
        status,
        summary,
        missing.then_some(
            "If you run this site, set the server to send the intermediate certificates as well.",
        ),
        details,
        Some(note.to_string()),
    )
}

fn names_card(host: &str, cert: &CertInfo) -> Finding {
    let covered = cert.covers(host);
    let mut details = vec![detail("Checked name", host)];

    // The names that match come first.
    let mut names: Vec<(bool, &str, String)> = cert
        .names
        .iter()
        .map(|name| {
            let matches = host.parse::<IpAddr>().is_err() && name_covers(name, host);
            (matches, "Name", name.clone())
        })
        .chain(cert.addresses.iter().map(|address| {
            let matches = host.parse::<IpAddr>().ok() == Some(*address);
            (matches, "Address", address.to_string())
        }))
        .collect();
    names.sort_by_key(|(matches, ..)| !matches);
    let listed = names.len();
    details.extend(names.into_iter().map(|(matches, label, name)| {
        detail(
            label,
            if matches {
                format!("{name} · matches")
            } else {
                name
            },
        )
    }));

    let (status, summary, note) = if covered {
        (Status::Ok, format!("Covers {host}"), None)
    } else if listed == 0 {
        (
            Status::Risk,
            "Lists no names".to_string(),
            Some(
                "Browsers only look at the names a certificate lists, and this one lists none."
                    .to_string(),
            ),
        )
    } else {
        (
            Status::Risk,
            format!("Does not cover {host}"),
            Some("A wildcard such as *.example.com covers one extra part in front of the name, such as www, and nothing more.".to_string()),
        )
    };
    card(&NAMES, status, summary, None, details, note)
}

fn validity_card(cert: &CertInfo, now: i64) -> Finding {
    let (status, summary) = if cert.is_expired(now) {
        let days = days_from(now - cert.not_after);
        (
            Status::Warning,
            if days == 0 {
                "Expired today".to_string()
            } else {
                format!("Expired {} ago", span(days))
            },
        )
    } else if cert.not_yet_valid(now) {
        (
            Status::Warning,
            format!("Starts in {}", span(days_from(cert.not_before - now))),
        )
    } else {
        let days = days_from(cert.not_after - now);
        let life = days_from(cert.not_after - cert.not_before);
        if days < EXPIRES_SOON_DAYS.min(life / 3) {
            (Status::Warning, format!("Expires in {}", span(days)))
        } else {
            (Status::Ok, format!("{} left", span(days)))
        }
    };
    let action = (status == Status::Warning && !cert.is_expired(now) && !cert.not_yet_valid(now))
        .then_some("If you run this site, renew the certificate before it ends so visitors do not see a warning.");
    card(
        &VALIDITY,
        status,
        summary,
        action,
        vec![
            detail("Valid from", cert.valid_from.clone()),
            detail("Valid until", cert.valid_until.clone()),
        ],
        None,
    )
}

fn issuer_card(cert: &CertInfo) -> Finding {
    let (status, summary) = if cert.self_signed {
        (Status::Warning, "Signed by itself".to_string())
    } else {
        let issuer = common_name(&cert.issuer).unwrap_or(&cert.issuer);
        (Status::Info, format!("Issued by {issuer}"))
    };
    card(
        &ISSUER,
        status,
        summary,
        None,
        vec![
            detail("Subject", cert.subject.clone()),
            detail("Issuer", cert.issuer.clone()),
            detail("Serial number", cert.serial.clone()),
        ],
        None,
    )
}

fn key_card(cert: &CertInfo) -> Finding {
    let mut key = detail("Public key", cert.key.clone());
    if let Some(weakness) = cert.key_weakness {
        key = key.because(weakness);
    }
    let mut signature = detail("Signature algorithm", cert.signature.clone());
    if let Some(weakness) = cert.signature_weakness {
        signature = signature.because(weakness);
    }
    let weak = cert.key_weakness.is_some() || cert.signature_weakness.is_some();
    card(
        &KEY,
        if weak { Status::Warning } else { Status::Ok },
        format!("{} · {}", cert.key, cert.signature),
        weak.then_some("If you run this site, replace the certificate with one that uses a stronger key and signature."),
        vec![key, signature],
        None,
    )
}

// =========================
// A certificate that could not be read
// =========================

fn connection_card(host: &str, address: Option<IpAddr>, failed: &Failed) -> Finding {
    let refused = matches!(failed, Failed::Handshake { code, .. } if is_refusal(*code));
    let (summary, action, said) = match failed {
        Failed::NotFound { text } => (
            "Server not found",
            "Check the spelling of the name. If it is right, the name may not exist or the DNS server may be having trouble.",
            text.clone(),
        ),
        Failed::Unreachable { code, text } => (
            "Could not connect",
            "Check your internet connection and that the site is online. It may also not accept secure connections on port 443, or something may be blocking it.",
            windows_said(*code, text),
        ),
        Failed::Handshake { code, text } if refused => (
            "Windows refused the certificate",
            "Do not enter passwords or payment details on this site. Try the check again to see the certificate's details.",
            windows_said(*code, text),
        ),
        Failed::Handshake { code, text } => (
            "Secure connection failed",
            "The server answered, but the secure handshake didn't finish. It may not offer secure connections here, or only use methods Windows no longer allows.",
            windows_said(*code, text),
        ),
    };
    let mut details = vec![detail("Host", host)];
    if let Some(address) = address {
        details.push(detail("Address", address.to_string()));
    }
    details.push(detail("Windows said", said));
    card(
        &CONNECTION,
        if refused {
            Status::Warning
        } else {
            Status::Unknown
        },
        summary.to_string(),
        Some(action),
        details,
        Some(if refused {
            "Windows refused this certificate, but it could not be read back, so Tenax cannot show its details."
        } else {
            "No certificate was read, so Tenax cannot say anything about the certificate. A failed connection is not a finding about the site."
        }
        .to_string()),
    )
}

// =========================
// The result
// =========================

pub fn build(
    host: &str,
    address: Option<IpAddr>,
    outcome: &Outcome,
    now: i64,
) -> (Verdict, Vec<Finding>) {
    match outcome {
        Outcome::Failed(failed) => {
            let (headline, detail) = match failed {
                Failed::NotFound { .. } => (
                    "The server could not be found.",
                    "The name did not lead to an address, so there was nothing to connect to.",
                ),
                Failed::Unreachable { .. } => (
                    "Could not connect to the server.",
                    "No certificate was read, so there is nothing to report about it.",
                ),
                Failed::Handshake { code, .. } if is_refusal(*code) => (
                    "Windows refused this site's certificate.",
                    "The certificate could not be read back, so only the reason Windows gave is shown.",
                ),
                Failed::Handshake { .. } => (
                    "Could not complete a secure connection.",
                    "The server answered, but no certificate was read, so there is nothing to report about it.",
                ),
            };
            let card = connection_card(host, address, failed);
            (
                Verdict {
                    status: card.status,
                    headline: headline.to_string(),
                    detail: detail.to_string(),
                },
                vec![card],
            )
        }
        Outcome::Reached { trust, cert, link } => {
            let (trust_card, problems) =
                trust_card(host, address, trust, cert, link.revocation, now);
            let mut findings = vec![
                trust_card,
                session_card(link.connection),
                chain_card(link, matches!(trust, Trust::Trusted)),
            ];
            match cert {
                Ok(cert) => {
                    findings.push(names_card(host, cert));
                    findings.push(validity_card(cert, now));
                    findings.push(issuer_card(cert));
                    findings.push(key_card(cert));
                }
                Err(message) => {
                    findings.push(card(
                        &ISSUER,
                        Status::Unknown,
                        "Could not be read".to_string(),
                        None,
                        Vec::new(),
                        Some(message.clone()),
                    ));
                }
            }

            let worst = findings
                .iter()
                .map(|finding| finding.status)
                .min()
                .unwrap_or(Status::Ok);
            let checked = match link.revocation {
                Revocation::Good => "Revocation was checked.",
                _ => "Revocation could not be checked.",
            };
            let verdict = match trust {
                Trust::Trusted if link.revocation == Revocation::Revoked => Verdict {
                    status: Status::Risk,
                    headline: "This certificate has been revoked.".to_string(),
                    detail: format!(
                        "Windows would accept it for {host}, but it, or a certificate above it, has been withdrawn."
                    ),
                },
                Trust::Trusted if worst >= Status::Info => Verdict {
                    status: Status::Ok,
                    headline: "Certificate accepted by Windows.".to_string(),
                    detail: format!(
                        "Windows trusts this certificate for {host} and found it has not been revoked."
                    ),
                },
                Trust::Trusted
                    if worst == Status::Limited && link.revocation != Revocation::Good =>
                {
                    Verdict {
                        status: Status::Limited,
                        headline: "Accepted by Windows, but revocation could not be checked."
                            .to_string(),
                        detail: format!(
                            "Windows trusts this certificate for {host}, but could not find out whether it has been withdrawn."
                        ),
                    }
                }
                Trust::Trusted => Verdict {
                    status: worst,
                    headline: "Certificate accepted by Windows, with points worth noting."
                        .to_string(),
                    detail: format!(
                        "Windows accepted the certificate, but some details need attention. {checked}"
                    ),
                },
                Trust::NotTrusted { .. } => {
                    let names: Vec<&str> = problems
                        .iter()
                        .map(|problem| problem_name(*problem))
                        .collect();
                    Verdict {
                        status: worst,
                        headline: "This certificate has problems.".to_string(),
                        detail: format!(
                            "Windows doesn't trust this certificate: {}.",
                            names.join(", ")
                        ),
                    }
                }
            };
            (verdict, findings)
        }
    }
}
