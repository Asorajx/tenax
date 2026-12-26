// Website Security: asks a public website for a page the way a browser would, and explains the
// security settings the server sends back. It describes configuration. It does not test for
// weaknesses, sign in, send forms or load anything the page refers to.
//
// It asks for, in order:
//   http://site/    only ever the home page, to see whether it is sent on to https
//   https://site/   or the exact page, following redirects, which is what gets analysed
//   the same page   once more, naming a made-up other website, to see what it lets other sites read
//
// Cookies are never kept or sent back, and their values are never read into the result.
//
// address.rs   what may be asked for, with no network code
// fetch.rs     one request at a time, the only network code
// csp.rs       reads Content Security Policy text
// findings.rs  turns the replies into cards, with no network code in it

mod address;
mod csp;
mod fetch;
mod findings;

#[cfg(test)]
mod tests;

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;
use url::Url;

use crate::finding::{Finding, Step, Verdict};
use fetch::{Problem, Reply, Transport, Web};

// The longest a whole check may take.
const CHECK_LIMIT: Duration = Duration::from_secs(30);
const MAX_REDIRECTS: usize = 5;
// A name that cannot belong to any real website.
const OTHER_SITE: &str = "https://tenax-check.invalid";

// Counts the checks. Starting or cancelling one makes every earlier one unwanted.
static CURRENT: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize)]
pub struct WebReport {
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    // The website that was checked, to hand to another tool.
    pub host: Option<String>,
}

// One request and what came back.
pub struct Exchange {
    pub url: Url,
    pub result: Result<Reply, Problem>,
}

// Everything that was asked and answered.
pub struct Seen {
    pub start: Url,
    pub page: bool,
    pub http: Vec<Exchange>,
    pub https: Vec<Exchange>,
    pub cors: Option<Exchange>,
}

// Where a reply sends the browser next, if it does.
pub fn redirect(exchange: &Exchange) -> Option<Url> {
    let reply = exchange.result.as_ref().ok()?;
    if !matches!(reply.status, 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let mut next = exchange.url.join(reply.first("location")?).ok()?;
    next.set_fragment(None);
    next.set_username("").ok()?;
    next.set_password(None).ok()?;
    Some(next)
}

fn allowed(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && url.port().is_none_or(|port| port == 80 || port == 443)
}

fn step(url: &Url, other_site: bool, result: &Result<Reply, Problem>, started: Instant) -> Step {
    let shown = address::shown(url);
    let action = if other_site {
        format!("Asked {shown} as another website would")
    } else {
        format!("Asked for {shown}")
    };
    let method = if other_site {
        "GET with an Origin header naming a made-up website. No cookies or sign-in sent"
    } else {
        "GET with no cookies or sign-in. Redirects are not followed automatically"
    };
    let (ok, outcome) = match result {
        Ok(reply) => (true, format!("Answered with status {}", reply.status)),
        Err(problem) => (false, findings::reason(problem)),
    };
    Step {
        ok,
        ..Step::new(
            &action,
            "Requested one address and read what the server said",
            method,
            outcome,
            started,
        )
    }
}

// Follows redirects from `start`, checking each one. Over http it stops once a redirect reaches
// https, and over https it never follows one back down to http.
async fn follow(
    transport: &impl Transport,
    start: Url,
    over_https: bool,
    steps: &mut Vec<Step>,
) -> Vec<Exchange> {
    let mut url = start;
    let mut seen = Vec::new();
    for _ in 0..=MAX_REDIRECTS {
        let started = Instant::now();
        let result = transport.get(&url, None, over_https).await;
        steps.push(step(&url, false, &result, started));
        let exchange = Exchange { url, result };
        let next = redirect(&exchange);
        seen.push(exchange);
        let Some(next) = next else { break };
        let changes_scheme = (next.scheme() == "https") != over_https;
        if !allowed(&next) || changes_scheme {
            break;
        }
        url = next;
    }
    seen
}

async fn run(transport: &impl Transport, start: Url, page: bool) -> Result<WebReport, String> {
    let mut steps = Vec::new();
    let mut plain = start.clone();
    plain.set_path("/");
    plain.set_query(None);
    plain
        .set_scheme("http")
        .map_err(|_| "That address cannot be used.".to_string())?;

    let https = follow(transport, start.clone(), true, &mut steps).await;
    // A website that may not be connected to is refused outright.
    if let Some(Err(Problem::Refused(reason))) = https.first().map(|first| &first.result) {
        return Err(reason.clone());
    }
    let http = follow(transport, plain, false, &mut steps).await;

    let answered = https.last().filter(|last| {
        last.result
            .as_ref()
            .is_ok_and(|reply| (200..300).contains(&reply.status))
    });
    let cors = match answered {
        Some(last) => {
            let started = Instant::now();
            let result = transport.get(&last.url, Some(OTHER_SITE), false).await;
            steps.push(step(&last.url, true, &result, started));
            Some(Exchange {
                url: last.url.clone(),
                result,
            })
        }
        None => None,
    };

    let host = start.host_str().map(str::to_string);
    let seen = Seen {
        start,
        page,
        http,
        https,
        cors,
    };
    let (verdict, mut findings) = findings::build(&seen, OTHER_SITE);
    if let Some(first) = findings.first_mut() {
        first.steps = steps;
    }
    Ok(WebReport {
        verdict,
        findings,
        host,
    })
}

// Called from the interface with invoke("preview_page", { address }). It shows exactly what
// would be sent for a specific page, and sends nothing.
#[tauri::command]
pub fn preview_page(address: String) -> Result<String, String> {
    address::parse(&address, true).map(String::from)
}

// Called from the interface with invoke("check_website", { address, page }).
#[tauri::command]
pub async fn check_website(address: String, page: bool) -> Result<WebReport, String> {
    crate::network::require()?;
    let start = address::parse(&address, page)?;
    let mine = CURRENT.fetch_add(1, Ordering::SeqCst) + 1;
    let deadline = Instant::now() + CHECK_LIMIT;
    let cancelled = move || {
        (CURRENT.load(Ordering::SeqCst) != mine).then(|| "The check was cancelled.".to_string())
    };
    // Cancelling, or turning network access off, drops the request that is in progress.
    crate::network::run_unless(cancelled, async move {
        run(&Web { deadline }, start, page).await
    })
    .await?
}

// Called from the interface with invoke("cancel_web_check").
#[tauri::command]
pub fn cancel_web_check() {
    CURRENT.fetch_add(1, Ordering::SeqCst);
    crate::network::wake_waiting();
}
