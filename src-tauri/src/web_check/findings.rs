// Turns the replies into cards. There is no network code here, so every case can be tested.
//
// Each card says which kind of result it is, so a safeguard that is missing is never worded as a
// weakness that has been shown to exist. Nothing is scored.

use url::Url;

use super::address::shown;
use super::csp::{Policy, weaknesses};
use super::fetch::{MAX_BODY, Problem, Reply};
use super::{Exchange, Seen, redirect};
use crate::finding::{Detail, Finding, Status, Verdict, count_of, detail};
use crate::ip_info::external::printable;

// HSTS shorter than this is called short. It is six months, in seconds.
const SHORT_HSTS: u64 = 15_552_000;
// The preload list asks for at least a year.
const PRELOAD_HSTS: u64 = 31_536_000;

#[derive(Clone, Copy)]
enum Kind {
    InPlace,
    Missing,
    Risky,
    Problem,
    Information,
    Unknown,
}

impl Kind {
    fn words(self) -> &'static str {
        match self {
            Kind::InPlace => "In place",
            Kind::Missing => "Missing safeguard",
            Kind::Risky => "Possibly risky setting",
            Kind::Problem => "Observed problem",
            Kind::Information => "For information",
            Kind::Unknown => "Could not be assessed",
        }
    }

    fn status(self) -> Status {
        match self {
            Kind::InPlace => Status::Ok,
            Kind::Missing | Kind::Risky => Status::Warning,
            Kind::Problem => Status::Risk,
            Kind::Information => Status::Info,
            Kind::Unknown => Status::Unknown,
        }
    }
}

struct Check {
    id: &'static str,
    title: &'static str,
    checked: &'static str,
    why: &'static str,
}

const HTTPS: Check = Check {
    id: "https",
    title: "HTTPS redirect",
    checked: "I asked for the home page over plain http.",
    why: "Plain http can be read and changed on the way, so a website should send visitors straight to https.",
};
const HSTS: Check = Check {
    id: "hsts",
    title: "HSTS",
    checked: "I read the Strict-Transport-Security header.",
    why: "It tells a browser to use only https for this site, which stops a connection being quietly downgraded.",
};
const CSP: Check = Check {
    id: "csp",
    title: "Content Security Policy",
    checked: "I read the policy in the headers and at the start of the page.",
    why: "It limits what a page may load and run, which reduces the harm an injected script can do.",
};
const FRAMING: Check = Check {
    id: "framing",
    title: "Clickjacking protection",
    checked: "I read whether other websites may show this page inside a frame.",
    why: "A hidden frame can trick someone into pressing a button they cannot see.",
};
const SNIFFING: Check = Check {
    id: "sniffing",
    title: "Content type sniffing",
    checked: "I read the X-Content-Type-Options header.",
    why: "Without it, a browser may guess that a file is a script when the server said it was something else.",
};
const REFERRER: Check = Check {
    id: "referrer",
    title: "Referrer policy",
    checked: "I read the Referrer-Policy header.",
    why: "It decides how much of this page's address is told to other sites when a visitor follows a link.",
};
const COOKIES: Check = Check {
    id: "cookies",
    title: "Cookies",
    checked: "I read the names and protections of cookies set on this visit. Their values are not read.",
    why: "A cookie that keeps someone signed in should not travel over plain http or be readable by scripts.",
};
const DISCLOSURE: Check = Check {
    id: "disclosure",
    title: "Information disclosure",
    checked: "I read headers that name the software the server runs.",
    why: "Exact versions make it easier to look for known weaknesses, though hiding them fixes nothing by itself.",
};
const CORS: Check = Check {
    id: "cors",
    title: "Cross-origin access (CORS)",
    checked: "I asked for the page as a made-up website would, without any sign-in.",
    why: "These headers decide whether scripts on other websites may read this site's replies.",
};
const OTHER: Check = Check {
    id: "other",
    title: "Other security headers",
    checked: "I looked for further headers that limit what a browser allows.",
    why: "They add protection for sites that need it. Many sites work well without them.",
};
const PAGE: Check = Check {
    id: "page",
    title: "Page reached",
    checked: "I followed the https address to the page it leads to.",
    why: "Settings can differ from page to page, so it matters which one was read.",
};
const REQUESTS: Check = Check {
    id: "requests",
    title: "Requests made",
    checked: "I listed every request this check sent.",
    why: "Each one is visible to the website, along with this PC's internet address.",
};

fn card(
    check: &Check,
    kind: Kind,
    summary: impl Into<String>,
    mut details: Vec<Detail>,
    action: Option<&str>,
    note: Option<&str>,
) -> Finding {
    details.insert(0, detail("Assessment", kind.words()));
    // What the mechanism is for is shown under what was seen, with anything particular to it.
    let note = note.map_or_else(
        || check.why.to_string(),
        |note| format!("{note} {}", check.why),
    );
    Finding {
        id: check.id.to_string(),
        status: kind.status(),
        title: check.title.to_string(),
        summary: summary.into(),
        checked: check.checked.to_string(),
        why: check.why.to_string(),
        action: action.map(str::to_string),
        details,
        note: Some(note),
        urls: Vec::new(),
        steps: Vec::new(),
    }
}

// A header as it is shown.
fn value(text: &str) -> String {
    printable(text, 200)
}

pub fn reason(problem: &Problem) -> String {
    match problem {
        Problem::Refused(why) => why.clone(),
        Problem::NotFound => "The name could not be found".to_string(),
        Problem::Certificate => "The certificate was not accepted".to_string(),
        Problem::TimedOut => "The server did not answer in time".to_string(),
        Problem::OutOfTime => "The check ran out of time".to_string(),
        Problem::Unreachable => "Could not connect".to_string(),
        Problem::Failed => "The reply could not be read".to_string(),
    }
}

// =========================
// Redirects
// =========================

fn hops(exchanges: &[Exchange]) -> Vec<Detail> {
    exchanges
        .iter()
        .map(|exchange| {
            let outcome = match (&exchange.result, redirect(exchange)) {
                (Ok(reply), Some(next)) => format!("{} → {}", reply.status, shown(&next)),
                (Ok(reply), None) => format!("status {}", reply.status),
                (Err(problem), _) => reason(problem),
            };
            detail(&shown(&exchange.url), outcome)
        })
        .collect()
}

fn https_card(seen: &Seen) -> Finding {
    let mut details = hops(&seen.http);
    let Some(last) = seen.http.last() else {
        return card(&HTTPS, Kind::Unknown, "Not checked", details, None, None);
    };
    let next: Option<Url> = redirect(last);
    let to_https = next.as_ref().is_some_and(|url| url.scheme() == "https");
    match &last.result {
        Ok(_) if to_https && seen.http.len() == 1 => card(
            &HTTPS,
            Kind::InPlace,
            "Sends visitors to https",
            details,
            None,
            None,
        ),
        Ok(_) if to_https => card(
            &HTTPS,
            Kind::Risky,
            "Reaches https after more http steps",
            details,
            Some("If you run this site, redirect straight to https in one step."),
            None,
        ),
        Ok(reply) if (200..300).contains(&reply.status) => card(
            &HTTPS,
            Kind::Problem,
            "Serves the page over plain http",
            details,
            Some(
                "Do not sign in over an http address. If you run this site, redirect all http requests to https.",
            ),
            None,
        ),
        Ok(_) => card(
            &HTTPS,
            Kind::Information,
            "No clear redirect to https",
            details,
            None,
            Some("The plain http address answered without serving a page or leading to https."),
        ),
        Err(Problem::Unreachable | Problem::TimedOut) => {
            details.push(detail("Plain http", "Did not answer"));
            card(
                &HTTPS,
                Kind::Information,
                "Plain http did not answer",
                details,
                None,
                Some(
                    "Nothing was served without encryption. A firewall or network could also be the reason.",
                ),
            )
        }
        Err(_) => card(
            &HTTPS,
            Kind::Unknown,
            "Could not be checked",
            details,
            None,
            None,
        ),
    }
}

// =========================
// HSTS
// =========================

fn max_age(header: &str) -> Option<u64> {
    header.split(';').find_map(|part| {
        let (name, value) = part.split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("max-age")
            .then(|| value.trim().trim_matches('"').parse().ok())?
    })
}

fn has_directive(header: &str, wanted: &str) -> bool {
    header
        .split(';')
        .any(|part| part.trim().eq_ignore_ascii_case(wanted))
}

fn hsts_card(reply: &Reply, from: String) -> Finding {
    let headers: Vec<&str> = reply.all("strict-transport-security").collect();
    let fix = Some(
        "If you run this site, send Strict-Transport-Security with a max-age of at least six months once every page works over https.",
    );
    // A browser only reads the first one.
    let Some(header) = headers.first() else {
        return card(&HSTS, Kind::Missing, "Not set", Vec::new(), fix, None);
    };
    let mut details = vec![detail("Header", value(header))];
    details.push(detail("Read from", from));
    let note = (headers.len() > 1)
        .then_some("The header was sent more than once. Browsers use only the first.");
    let Some(age) = max_age(header) else {
        return card(&HSTS, Kind::Risky, "Cannot be read", details, fix, note);
    };
    let subdomains = has_directive(header, "includeSubDomains");
    details.push(detail("Lasts", format!("{} days", age / 86_400)));
    details.push(detail(
        "Covers subdomains",
        if subdomains { "Yes" } else { "No" },
    ));
    let preload = has_directive(header, "preload") && subdomains && age >= PRELOAD_HSTS;
    details.push(detail(
        "Preload requirements in header",
        if preload { "Met" } else { "Not met" },
    ));
    let (kind, summary) = if age == 0 {
        (Kind::Risky, "Turned off (max-age 0)")
    } else if age < SHORT_HSTS {
        (Kind::Risky, "Set for a short time")
    } else {
        (Kind::InPlace, "Set")
    };
    let action = matches!(kind, Kind::Risky).then_some(fix).flatten();
    card(&HSTS, kind, summary, details, action, note)
}

// =========================
// Content Security Policy
// =========================

// The policies written inside the page.
fn meta_policies(body: &str) -> Vec<String> {
    let page = scraper::Html::parse_document(body);
    let Ok(metas) = scraper::Selector::parse("meta[http-equiv]") else {
        return Vec::new();
    };
    page.select(&metas)
        .filter(|meta| {
            meta.attr("http-equiv")
                .is_some_and(|name| name.eq_ignore_ascii_case("content-security-policy"))
        })
        .filter_map(|meta| meta.attr("content"))
        .map(str::to_string)
        .collect()
}

// One header can carry several policies, separated by commas.
fn header_policies<'a>(reply: &'a Reply, name: &'a str) -> Vec<&'a str> {
    reply
        .all(name)
        .flat_map(|header| header.split(','))
        .filter(|policy| !policy.trim().is_empty())
        .collect()
}

fn csp_card(reply: &Reply) -> Finding {
    let headers = header_policies(reply, "content-security-policy");
    let report_only = header_policies(reply, "content-security-policy-report-only");
    let metas = reply.body.as_deref().map(meta_policies).unwrap_or_default();

    let mut details: Vec<Detail> = headers.iter().map(|p| detail("Header", value(p))).collect();
    details.extend(metas.iter().map(|p| detail("In the page", value(p))));
    details.extend(report_only.iter().map(|p| detail("Report only", value(p))));
    let cut = reply.cut_short.then(|| {
        format!(
            "Only the start of the page was read (at most {} KB), so a policy written later would be missed.",
            MAX_BODY / 1024
        )
    });
    let fix = Some(
        "If you run this site, add a Content-Security-Policy that limits scripts to your own, using nonces or hashes rather than 'unsafe-inline'.",
    );

    let policies: Vec<Policy> = headers
        .iter()
        .copied()
        .chain(metas.iter().map(String::as_str))
        .map(Policy::read)
        .collect();
    if policies.is_empty() {
        let summary = if report_only.is_empty() {
            "Not set"
        } else {
            "Only reporting, nothing is blocked"
        };
        return card(&CSP, Kind::Missing, summary, details, fix, cut.as_deref());
    }

    let scripts: Vec<&[String]> = policies.iter().filter_map(Policy::scripts).collect();
    if scripts.is_empty() {
        return card(
            &CSP,
            Kind::Missing,
            "Does not limit scripts",
            details,
            fix,
            cut.as_deref(),
        );
    }
    // Every policy is enforced, so only what all of them allow gets through.
    let mut shared = weaknesses(scripts[0]);
    for sources in &scripts[1..] {
        let other = weaknesses(sources);
        shared.retain(|weakness| other.contains(weakness));
    }
    for weakness in &shared {
        details.push(detail("Weakness", *weakness));
    }
    let limits = |name: &str| policies.iter().any(|policy| policy.get(name).is_some());
    if !limits("object-src") && !limits("default-src") {
        details.push(detail("Plugins (object-src)", "Not limited"));
    }
    if !limits("base-uri") {
        details.push(detail("Page base address (base-uri)", "Not limited"));
    }
    if shared.is_empty() {
        card(
            &CSP,
            Kind::InPlace,
            "Limits scripts",
            details,
            None,
            cut.as_deref(),
        )
    } else {
        card(
            &CSP,
            Kind::Risky,
            "Set, but weak for scripts",
            details,
            fix,
            cut.as_deref(),
        )
    }
}

// =========================
// Other headers
// =========================

fn framing_card(reply: &Reply) -> Finding {
    // Only a policy in a header can control framing. Browsers ignore it inside the page.
    let ancestors: Vec<Vec<String>> = header_policies(reply, "content-security-policy")
        .into_iter()
        .filter_map(|text| {
            Policy::read(text)
                .get("frame-ancestors")
                .map(<[String]>::to_vec)
        })
        .collect();
    let mut options: Vec<String> = reply
        .all("x-frame-options")
        .flat_map(|header| header.split(','))
        .map(|option| option.trim().to_ascii_uppercase())
        .collect();
    options.sort();
    options.dedup();

    let mut details: Vec<Detail> = ancestors
        .iter()
        .map(|list| detail("frame-ancestors", value(&list.join(" "))))
        .collect();
    details.extend(options.iter().map(|o| detail("X-Frame-Options", value(o))));
    let fix = Some(
        "If you run this site, send Content-Security-Policy: frame-ancestors 'none' (or 'self').",
    );

    if !ancestors.is_empty() {
        let open = ancestors.iter().all(|list| {
            list.iter()
                .any(|source| matches!(source.as_str(), "*" | "https:" | "http:"))
        });
        return if open {
            card(
                &FRAMING,
                Kind::Risky,
                "Any website may frame it",
                details,
                fix,
                None,
            )
        } else {
            card(
                &FRAMING,
                Kind::InPlace,
                "Framing is limited",
                details,
                None,
                None,
            )
        };
    }
    match options.as_slice() {
        [] => card(&FRAMING, Kind::Missing, "Not set", details, fix, None),
        [one] if one == "DENY" || one == "SAMEORIGIN" => card(
            &FRAMING,
            Kind::InPlace,
            "Framing is limited",
            details,
            None,
            None,
        ),
        [_] => card(
            &FRAMING,
            Kind::Risky,
            "Value browsers do not support",
            details,
            fix,
            None,
        ),
        _ => card(
            &FRAMING,
            Kind::Risky,
            "Conflicting values",
            details,
            fix,
            None,
        ),
    }
}

fn sniffing_card(reply: &Reply) -> Finding {
    let header = reply.first("x-content-type-options");
    let details = header
        .map(|text| vec![detail("X-Content-Type-Options", value(text))])
        .unwrap_or_default();
    let fix = Some("If you run this site, send X-Content-Type-Options: nosniff.");
    match header.map(|text| text.split(',').next().unwrap_or_default().trim()) {
        Some(first) if first.eq_ignore_ascii_case("nosniff") => card(
            &SNIFFING,
            Kind::InPlace,
            "Guessing is turned off",
            details,
            None,
            None,
        ),
        Some(_) => card(
            &SNIFFING,
            Kind::Risky,
            "Value not recognised",
            details,
            fix,
            None,
        ),
        None => card(&SNIFFING, Kind::Missing, "Not set", details, fix, None),
    }
}

fn referrer_card(reply: &Reply) -> Finding {
    const KNOWN: [&str; 8] = [
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    ];
    let all: Vec<String> = reply
        .all("referrer-policy")
        .flat_map(|header| header.split(','))
        .map(|policy| policy.trim().to_ascii_lowercase())
        .collect();
    let details = reply
        .all("referrer-policy")
        .map(|text| detail("Referrer-Policy", value(text)))
        .collect();
    // A browser uses the last one it understands.
    match all.iter().rev().find(|p| KNOWN.contains(&p.as_str())) {
        None => card(
            &REFERRER,
            Kind::Information,
            "Left to the browser",
            details,
            None,
            Some("Current browsers then tell other sites only the site's name, not the page."),
        ),
        Some(policy) if policy == "unsafe-url" || policy == "no-referrer-when-downgrade" => card(
            &REFERRER,
            Kind::Risky,
            "Shares the full address with other sites",
            details,
            Some("If you run this site, use strict-origin-when-cross-origin or no-referrer."),
            None,
        ),
        Some(policy) => card(
            &REFERRER,
            Kind::InPlace,
            policy.clone(),
            details,
            None,
            None,
        ),
    }
}

// =========================
// Cookies
// =========================

fn cookies_card(exchanges: &[&Exchange]) -> Finding {
    let mut details = Vec::new();
    let mut names: Vec<&str> = Vec::new();
    let mut weak = 0;
    for exchange in exchanges {
        let Ok(reply) = &exchange.result else {
            continue;
        };
        for cookie in &reply.cookies {
            if names.contains(&cookie.name.as_str()) {
                continue;
            }
            names.push(&cookie.name);
            let lower = cookie.name.to_ascii_lowercase();
            let sign_in = ["sess", "sid", "auth", "token", "login"]
                .iter()
                .any(|word| lower.contains(word));
            let mut wrong = Vec::new();
            if !cookie.secure {
                wrong.push("no Secure");
            }
            if cookie
                .same_site
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("none"))
                && !cookie.secure
            {
                wrong.push("browsers reject SameSite=None without Secure");
            }
            if !cookie.http_only && sign_in {
                wrong.push("may be a sign-in cookie, and scripts can read it");
            }
            let host_rule = cookie.name.starts_with("__Host-")
                && (!cookie.secure || cookie.domain || !cookie.root_path);
            if host_rule || (cookie.name.starts_with("__Secure-") && !cookie.secure) {
                wrong.push("breaks the rules of its name prefix, so browsers reject it");
            }

            let flags = format!(
                "Secure {} · HttpOnly {} · SameSite {}",
                if cookie.secure { "yes" } else { "no" },
                if cookie.http_only { "yes" } else { "no" },
                cookie.same_site.as_deref().unwrap_or("not set"),
            );
            let row = detail(&cookie.name, flags);
            details.push(if wrong.is_empty() {
                row
            } else {
                weak += 1;
                row.because(wrong.join("; "))
            });
        }
    }
    let note = Some(
        "Tenax cannot tell what a cookie is for. A missing flag matters most on a cookie that keeps someone signed in. Cookies set after signing in were not seen.",
    );
    if names.is_empty() {
        card(
            &COOKIES,
            Kind::Information,
            "None set on this visit",
            details,
            None,
            note,
        )
    } else if weak > 0 {
        card(
            &COOKIES,
            Kind::Risky,
            format!("{} with weak protection", count_of(weak, "cookie")),
            details,
            Some(
                "If you run this site, set Secure, HttpOnly and SameSite on cookies unless there is a reason not to.",
            ),
            note,
        )
    } else {
        card(
            &COOKIES,
            Kind::Information,
            count_of(names.len(), "cookie"),
            details,
            None,
            note,
        )
    }
}

fn disclosure_card(reply: &Reply) -> Finding {
    let mut details = Vec::new();
    let mut versions = false;
    for name in [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-generator",
    ] {
        for text in reply.all(name) {
            // A number with a dot, or after a slash, reads as a version.
            let version = text
                .split(['/', ' '])
                .skip(usize::from(name == "server" || name == "x-powered-by"))
                .any(|word| word.starts_with(|c: char| c.is_ascii_digit()));
            versions |= version || name.ends_with("-version");
            details.push(detail(name, value(text)));
        }
    }
    if versions {
        card(
            &DISCLOSURE,
            Kind::Risky,
            "Announces software versions",
            details,
            Some(
                "If you run this site, remove version numbers from these headers and keep the software up to date.",
            ),
            Some("Tenax does not check these versions for known weaknesses."),
        )
    } else if details.is_empty() {
        card(
            &DISCLOSURE,
            Kind::Information,
            "No software headers",
            details,
            None,
            None,
        )
    } else {
        card(
            &DISCLOSURE,
            Kind::Information,
            "Names software, no versions",
            details,
            None,
            None,
        )
    }
}

fn cors_card(exchange: Option<&Exchange>, other_site: &str) -> Finding {
    let Some(Ok(reply)) = exchange.map(|e| &e.result) else {
        return card(
            &CORS,
            Kind::Unknown,
            "Could not be checked",
            Vec::new(),
            None,
            None,
        );
    };
    let origin = reply.first("access-control-allow-origin").map(str::trim);
    let credentials = reply
        .first("access-control-allow-credentials")
        .is_some_and(|text| text.trim().eq_ignore_ascii_case("true"));
    let mut details = vec![detail(
        "Allow-Origin",
        origin.map_or_else(|| "Not sent".to_string(), value),
    )];
    if credentials {
        details.push(detail("Allow-Credentials", "true"));
    }
    let note = Some(
        "This is one page, asked without signing in. Permitting other websites is normal for public data, and is only a weakness if replies hold something private. Preflight requests and other pages were not tried.",
    );
    let review = Some(
        "If you run this site, allow only the websites that need access, especially for anything behind a sign-in.",
    );
    match origin {
        None => card(
            &CORS,
            Kind::Information,
            "Other websites cannot read replies",
            details,
            None,
            note,
        ),
        Some("*") if credentials => card(
            &CORS,
            Kind::Risky,
            "Contradictory: any website, with sign-ins",
            details,
            review,
            Some(
                "Browsers refuse this combination, so it usually means the setting is not what was intended.",
            ),
        ),
        Some("*") => card(
            &CORS,
            Kind::Information,
            "Any website may read public replies",
            details,
            None,
            note,
        ),
        Some(echo) if echo == other_site && credentials => card(
            &CORS,
            Kind::Risky,
            "Accepted a made-up website, with sign-ins",
            details,
            review,
            note,
        ),
        Some(echo) if echo == other_site => card(
            &CORS,
            Kind::Information,
            "Accepted a made-up website, without sign-ins",
            details,
            None,
            note,
        ),
        Some("null") => card(
            &CORS,
            Kind::Risky,
            "Allows the \"null\" origin",
            details,
            review,
            note,
        ),
        Some(_) => card(
            &CORS,
            Kind::Information,
            "Limited to named websites",
            details,
            None,
            note,
        ),
    }
}

fn other_card(reply: &Reply) -> Finding {
    let details = [
        "permissions-policy",
        "cross-origin-opener-policy",
        "cross-origin-resource-policy",
        "cross-origin-embedder-policy",
        "x-xss-protection",
    ]
    .iter()
    .map(|name| {
        detail(
            name,
            reply
                .first(name)
                .map_or_else(|| "Not set".to_string(), value),
        )
    })
    .collect();
    card(
        &OTHER,
        Kind::Information,
        "Optional settings",
        details,
        None,
        Some("X-XSS-Protection is obsolete. Current browsers ignore it."),
    )
}

// =========================
// The result
// =========================

fn requests_card(seen: &Seen) -> Finding {
    let mut details = hops(&seen.https);
    details.extend(hops(&seen.http));
    if let Some(cors) = &seen.cors {
        details.extend(hops(std::slice::from_ref(cors)));
    }
    let count = details.len();
    card(
        &REQUESTS,
        Kind::Information,
        count_of(count, "request"),
        details,
        None,
        Some(
            "No cookies, sign-in or page resources were sent or loaded. Windows may also contact certificate authorities.",
        ),
    )
}

fn page_card(seen: &Seen, blocked: bool) -> Finding {
    let last = seen.https.last();
    let mut details = vec![detail("Asked for", shown(&seen.start))];
    if let Some(last) = last {
        details.push(detail("Read", shown(&last.url)));
    }
    let note = if seen.page {
        "Only this page was read. Others on the same website may be set up differently."
    } else {
        "Only the home page was asked for, without any path or query. Other pages may be set up differently."
    };
    let summary = last.map_or_else(String::new, |last| shown(&last.url));
    let kind = if blocked {
        Kind::Unknown
    } else {
        Kind::Information
    };
    card(&PAGE, kind, summary, details, None, Some(note))
}

fn verdict(status: Status, headline: &str, detail: &str) -> Verdict {
    Verdict {
        status,
        headline: headline.to_string(),
        detail: detail.to_string(),
    }
}

pub fn build(seen: &Seen, other_site: &str) -> (Verdict, Vec<Finding>) {
    let last = seen.https.last();
    let reply = last.and_then(|last| last.result.as_ref().ok());
    let redirecting = last.and_then(redirect);

    // Without a page, only the redirect and the reason can be reported.
    let Some(reply) = reply.filter(|_| redirecting.is_none()) else {
        let (summary, action) = match (last.map(|last| &last.result), &redirecting) {
            (_, Some(next)) if next.scheme() == "http" => (
                "https sends visitors back to plain http".to_string(),
                "Do not sign in on this site. If you run it, never redirect from https to http.",
            ),
            (_, Some(_)) => (
                "Too many redirects, or one that cannot be followed".to_string(),
                "Try the address the website redirects to.",
            ),
            (Some(Err(Problem::Certificate)), _) => (
                "The certificate was not accepted".to_string(),
                "Use TLS Certificate to see what is wrong with it.",
            ),
            (Some(Err(problem)), _) => (
                reason(problem),
                "Check the address and your connection, then try again.",
            ),
            _ => ("No page was returned".to_string(), "Try again."),
        };
        let downgrade = redirecting.is_some_and(|next| next.scheme() == "http");
        let kind = if downgrade {
            Kind::Problem
        } else {
            Kind::Unknown
        };
        let failed = card(
            &PAGE,
            kind,
            summary.clone(),
            hops(&seen.https),
            Some(action),
            None,
        );
        let headline = if downgrade {
            "A security problem was observed."
        } else {
            "The website's page could not be read."
        };
        return (
            verdict(failed.status, headline, &format!("{summary}.")),
            vec![failed, https_card(seen), requests_card(seen)],
        );
    };

    // A refusal or an error page has its own headers, which may not be the site's usual ones.
    let blocked = !(200..300).contains(&reply.status);
    // A browser keeps HSTS from any https reply of the same website, a redirect included.
    let same_site: Vec<(&Url, &Reply)> = seen
        .https
        .iter()
        .filter(|exchange| exchange.url.host_str() == seen.start.host_str())
        .filter_map(|exchange| Some((&exchange.url, exchange.result.as_ref().ok()?)))
        .collect();
    let (hsts_url, hsts_reply) = same_site
        .iter()
        .copied()
        .find(|(_, reply)| reply.first("strict-transport-security").is_some())
        .or_else(|| same_site.first().copied())
        .unwrap_or((&seen.start, reply));
    let visits: Vec<&Exchange> = seen.https.iter().chain(&seen.http).collect();
    let mut findings = vec![
        page_card(seen, blocked),
        https_card(seen),
        hsts_card(hsts_reply, shown(hsts_url)),
        csp_card(reply),
        framing_card(reply),
        sniffing_card(reply),
        referrer_card(reply),
        cookies_card(&visits),
        disclosure_card(reply),
        cors_card(seen.cors.as_ref(), other_site),
        other_card(reply),
    ];
    let worst = findings
        .iter()
        .map(|finding| finding.status)
        .min()
        .unwrap_or(Status::Ok);
    findings.push(requests_card(seen));

    let verdict = if blocked {
        verdict(
            Status::Limited,
            "The website did not return its normal page.",
            &format!(
                "It answered with status {}, so these results may describe an error or blocking page.",
                reply.status
            ),
        )
    } else if worst == Status::Risk {
        verdict(
            Status::Risk,
            "A security problem was observed.",
            "See the cards marked as an observed problem.",
        )
    } else if worst == Status::Warning {
        verdict(
            Status::Warning,
            "Some safeguards are missing or could be stronger.",
            "This describes the settings sent. It does not show that the website can be attacked.",
        )
    } else {
        // The CORS request can fail on its own.
        let status = if worst == Status::Unknown {
            Status::Limited
        } else {
            Status::Ok
        };
        verdict(
            status,
            "No problems seen in the settings checked.",
            "This covers one page's settings. It does not mean the website has no weaknesses.",
        )
    };
    (verdict, findings)
}
