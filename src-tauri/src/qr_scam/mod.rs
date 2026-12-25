// QR Code Checker: reads what QR codes contain and says whether they look like a scam.
//
// The interface reads the codes out of an image on this PC and sends only their text here. This
// side works out what each one is, and for a web link it uses the URL Checker, so the two tools
// agree. Nothing is opened, followed or sent, and nothing is stored.
//
// The text comes from an image that anyone could have made, so it is treated as untrusted. It is
// only ever read. Its length is capped, hidden characters are taken out, and a secret in it is
// never shown.
//
// payload.rs   works out what a code contains, with no network or Windows code
// findings.rs  turns that into cards

mod findings;
pub(crate) mod payload;

#[cfg(test)]
mod tests;

use std::time::Instant;

use serde::Serialize;

use crate::finding::{Finding, Status, Step, Verdict, detail};
use payload::{
    MAX_LENGTH, Payload, classify, clean, hide_secrets, is_secret_name, linkable, mask_address,
};

use crate::url_check::Breakdown;

// The most codes read from one image. It must match MAX_CODES in src/app/qrImage.ts.
const MAX_CODES: usize = 5;

// The most links checked in one code.
const MAX_LINKS: usize = 5;

#[derive(Serialize)]
pub struct QrReport {
    pub verdict: Verdict,
    // Every card, for the activity log. Each code and link below says which ones are its own.
    pub findings: Vec<Finding>,
    pub codes: Vec<Code>,
}

// What one code in the image came to.
#[derive(Serialize)]
pub struct Code {
    pub status: Status,
    pub summary: String,
    // The id of the card that says what the code holds.
    pub card: String,
    pub links: Vec<Link>,
    // Links beyond the most that are checked.
    pub unchecked: usize,
    // The code itself gives away a password or a secret, so its picture is covered.
    pub secret: bool,
}

#[derive(Serialize)]
pub struct Link {
    // The address to hand to the URL Checker, with passwords and keys hidden.
    pub address: String,
    pub status: Status,
    pub host: String,
    pub cards: Vec<String>,
    pub breakdown: Option<Breakdown>,
}

// Called from the interface with invoke("check_qr", { payloads }).
#[tauri::command]
pub fn check_qr(payloads: Vec<String>) -> Result<QrReport, String> {
    if payloads.is_empty() {
        return Err("No QR code was found.".to_string());
    }
    if payloads.len() > MAX_CODES {
        return Err("That image has too many codes to read.".to_string());
    }
    // The message of a panic can repeat what was being read, so a failure becomes a plain error.
    std::panic::catch_unwind(|| Ok(analyse(&payloads)))
        .unwrap_or_else(|_| Err("Tenax could not read this code.".to_string()))
}

// Cards from the URL Checker say which code, and which link in it, they are about.
fn label(findings: Vec<Finding>, code: Option<usize>, link: Option<usize>) -> Vec<Finding> {
    findings
        .into_iter()
        .map(|mut finding| {
            if let Some(link) = link {
                finding.id = format!("link-{link}-{}", finding.id);
                finding.title = format!("Link {link} · {}", finding.title);
            }
            if let Some(code) = code {
                finding.id = format!("qr-{code}-{}", finding.id);
                finding.title = format!("Code {code} · {}", finding.title);
            }
            finding
        })
        .collect()
}

// The breakdown repeats the address, so secrets are taken out of it as they are from the card.
fn mask(breakdown: &mut Breakdown) -> bool {
    let mut hidden = false;
    for parameter in &mut breakdown.parameters {
        let (value, inner) = mask_address(&parameter.value);
        if is_secret_name(&parameter.label) && !parameter.value.is_empty() {
            parameter.value = "hidden".to_string();
            hidden = true;
        } else if inner {
            parameter.value = value;
            hidden = true;
        }
    }
    for part in &mut breakdown.parts {
        if part.kind == "query" && hidden {
            let pairs: Vec<String> = breakdown
                .parameters
                .iter()
                .map(|p| format!("{}={}", p.label, p.value))
                .collect();
            part.text = format!("?{}", pairs.join("&"));
        } else if part.kind == "fragment" && part.text.contains('=') {
            let (masked, secret) = hide_secrets(&format!("https://x.invalid/{}", part.text));
            if secret && let Some((_, fragment)) = masked.split_once('#') {
                part.text = format!("#{fragment}");
                hidden = true;
            }
        } else if part.kind == "user" && part.text.contains(":hidden@") {
            hidden = true;
        }
    }
    hidden
}

fn analyse(texts: &[String]) -> QrReport {
    let total = texts.len();
    let mut findings = Vec::new();
    let mut verdicts = Vec::new();
    let mut codes = Vec::new();

    for (index, text) in texts.iter().enumerate() {
        let started = Instant::now();
        let number = (total > 1).then_some(index + 1);

        if text.chars().count() > MAX_LENGTH {
            let card = findings::too_long(index, total);
            let verdict = Verdict {
                status: card.status,
                headline: "This code is too long to read".to_string(),
                detail: card.action.clone().unwrap_or_default(),
            };
            codes.push(Code {
                status: card.status,
                summary: card.summary.clone(),
                card: card.id.clone(),
                links: Vec::new(),
                unchecked: 0,
                secret: false,
            });
            verdicts.push((index, verdict));
            findings.push(card);
            continue;
        }

        let (text, hidden) = clean(text);
        let payload = classify(&text);
        let mut card = findings::header(index, total, &payload, hidden);
        card.steps.push(Step::new(
            "Read what the QR code contains",
            "Looked at what the code holds, without opening anything",
            "Pattern match on the text read from the image. No network, no files.",
            format!("{} read", card.summary),
            started,
        ));
        let is_link = matches!(payload, Payload::Link(_));
        let found = linkable(&text, &payload);
        let unchecked = found.len().saturating_sub(MAX_LINKS);
        let many = found.len() > 1;
        let mut secret = match &payload {
            Payload::TwoFactor { .. } | Payload::TwoFactorTransfer => true,
            Payload::Wifi { has_password, .. } => *has_password,
            Payload::Text(text) | Payload::Command(text) => findings::masked_text(text) != *text,
            _ => false,
        };

        // Every link is judged by the URL Checker, so the two tools agree.
        let mut links = Vec::new();
        let mut cards = Vec::new();
        let mut worst: Option<Verdict> = None;
        for (at, address) in found.iter().take(MAX_LINKS).enumerate() {
            match crate::url_check::analyse(address) {
                Ok(mut report) => {
                    if let Some(breakdown) = &mut report.breakdown {
                        secret |= mask(breakdown);
                    }
                    let own = label(report.findings, number, many.then_some(at + 1));
                    links.push(Link {
                        address: mask_address(address).0,
                        status: report.verdict.status,
                        host: report
                            .breakdown
                            .as_ref()
                            .map_or_else(|| "Link".to_string(), |b| b.host.clone()),
                        cards: own.iter().map(|card| card.id.clone()).collect(),
                        breakdown: report.breakdown,
                    });
                    cards.extend(own);
                    if worst
                        .as_ref()
                        .is_none_or(|w| report.verdict.status < w.status)
                    {
                        worst = Some(report.verdict);
                    }
                }
                Err(problem) => {
                    card.status = card.status.min(Status::Limited);
                    card.details.push(detail("Problem", problem.clone()));
                    if is_link {
                        worst = Some(Verdict {
                            status: Status::Limited,
                            headline: "This link could not be checked".to_string(),
                            detail: problem,
                        });
                    }
                }
            }
        }

        let own = findings::verdict(&payload, &card);
        let mut verdict = match worst {
            // For a link code the link is the content. Otherwise the link has to be the worse one.
            Some(link) if is_link || link.status < own.status => link,
            Some(_) if matches!(payload, Payload::Text(_)) => Verdict {
                headline: "This code holds text with a link".to_string(),
                detail: "No common phishing indicators in the link. That does not rule out a scam."
                    .to_string(),
                ..own
            },
            _ => own,
        };
        // Hidden characters in the text are a warning of their own, even if the link looks fine.
        if is_link && hidden && card.status < verdict.status {
            verdict = Verdict {
                status: card.status,
                headline: "The link in this code has hidden characters".to_string(),
                detail: "A genuine code rarely needs text that cannot be seen. Do not open it."
                    .to_string(),
            };
        }
        // A link code is listed by what its link came to.
        codes.push(Code {
            status: verdict.status.min(card.status),
            summary: card.summary.clone(),
            card: card.id.clone(),
            links,
            unchecked,
            secret,
        });
        findings.push(card);
        findings.extend(cards);
        verdicts.push((index, verdict));
    }

    // The most serious result speaks for the whole image, and says which code it is about.
    let (index, mut verdict) = verdicts
        .into_iter()
        .min_by_key(|(_, verdict)| verdict.status)
        .expect("there is at least one code");
    if total > 1 {
        verdict.headline = format!("Code {}: {}", index + 1, verdict.headline);
    }
    QrReport {
        verdict,
        findings,
        codes,
    }
}
