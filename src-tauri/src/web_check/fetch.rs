// The only network code in Website Security. It asks for one address at a time and follows nothing
// by itself. Only public addresses are connected to, the one that was checked is the one used, and
// the certificate is always verified.

use std::future::Future;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use reqwest::Client;
use reqwest::redirect::Policy;
use url::{Host, Url};

use crate::ip_info::external::printable;
use crate::tls_check::target::check_addresses;

const TIMEOUT: Duration = Duration::from_secs(10);
// How much of a page is read, to find a policy written inside it.
pub const MAX_BODY: usize = 256 * 1024;
// The most headers kept, and the longest one.
const MAX_HEADERS: usize = 200;
const MAX_VALUE: usize = 4096;
const MAX_COOKIES: usize = 50;

// A cookie as the server set it, without its value, which is never kept.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Cookie {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
    pub domain: bool,
    pub root_path: bool,
}

impl Cookie {
    pub fn read(header: &str) -> Option<Cookie> {
        let mut parts = header.split(';');
        let name = parts.next()?.split_once('=')?.0.trim();
        if name.is_empty() {
            return None;
        }
        let mut cookie = Cookie {
            name: printable(name, 60),
            ..Cookie::default()
        };
        for part in parts {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            let value = value.trim();
            match key.trim().to_ascii_lowercase().as_str() {
                "secure" => cookie.secure = true,
                "httponly" => cookie.http_only = true,
                "samesite" => cookie.same_site = Some(printable(value, 20)),
                "domain" => cookie.domain = !value.is_empty(),
                "path" => cookie.root_path = value == "/",
                _ => {}
            }
        }
        Some(cookie)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Reply {
    pub status: u16,
    // Names in lower case. Cookies are kept apart.
    pub headers: Vec<(String, String)>,
    pub cookies: Vec<Cookie>,
    // The start of the page, when it was asked for and is a web page.
    pub body: Option<String>,
    pub cut_short: bool,
}

impl Reply {
    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn first(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Problem {
    // The address may not be connected to. The reason says why.
    Refused(String),
    NotFound,
    Certificate,
    TimedOut,
    // The time allowed for the whole check was used up.
    OutOfTime,
    Unreachable,
    Failed,
}

pub trait Transport: Sync {
    fn get(
        &self,
        url: &Url,
        origin: Option<&str>,
        read_body: bool,
    ) -> impl Future<Output = Result<Reply, Problem>> + Send;
}

pub struct Web {
    pub deadline: Instant,
}

// The addresses to connect to, all of which must be public.
async fn resolve(url: &Url) -> Result<(String, Vec<SocketAddr>), Problem> {
    let (host, addresses) = match url.host() {
        Some(Host::Ipv4(ip)) => (ip.to_string(), vec![IpAddr::V4(ip)]),
        Some(Host::Ipv6(ip)) => (ip.to_string(), vec![IpAddr::V6(ip)]),
        Some(Host::Domain(name)) => {
            let name = name.to_string();
            let asked = name.clone();
            let found = tauri::async_runtime::spawn_blocking(move || {
                (asked.as_str(), 0)
                    .to_socket_addrs()
                    .map(|found| found.map(|addr| addr.ip()).collect::<Vec<_>>())
            })
            .await
            .map_err(|_| Problem::Failed)?
            .map_err(|_| Problem::NotFound)?;
            (name, found)
        }
        None => return Err(Problem::Failed),
    };
    check_addresses(&host, &addresses).map_err(Problem::Refused)?;
    // Port 0 leaves the port to the address being asked for.
    let pinned = addresses.iter().map(|ip| SocketAddr::new(*ip, 0)).collect();
    Ok((host, pinned))
}

// Whether an error came from Windows refusing the certificate.
fn refused_certificate(error: &reqwest::Error) -> bool {
    let mut next: Option<&dyn std::error::Error> = Some(error);
    while let Some(current) = next {
        let text = format!("{current} {current:?}").to_ascii_lowercase();
        if text.contains("certificate") || text.contains("-214676") {
            return true;
        }
        next = current.source();
    }
    false
}

fn problem(error: reqwest::Error) -> Problem {
    if error.is_timeout() {
        Problem::TimedOut
    } else if refused_certificate(&error) {
        Problem::Certificate
    } else if error.is_connect() {
        Problem::Unreachable
    } else {
        Problem::Failed
    }
}

impl Transport for Web {
    async fn get(
        &self,
        url: &Url,
        origin: Option<&str>,
        read_body: bool,
    ) -> Result<Reply, Problem> {
        crate::network::require().map_err(Problem::Refused)?;
        let (host, addresses) = resolve(url).await?;
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Problem::OutOfTime);
        }
        send(url, &host, &addresses, TIMEOUT.min(left), origin, read_body).await
    }
}

// Sends one request to addresses that have already been checked.
pub async fn send(
    url: &Url,
    host: &str,
    addresses: &[SocketAddr],
    timeout: Duration,
    origin: Option<&str>,
    read_body: bool,
) -> Result<Reply, Problem> {
    // No proxy, so the address that was checked is the one connected to. Cookies are not
    // kept, as reqwest has no cookie store here.
    let client = Client::builder()
        .timeout(timeout)
        .redirect(Policy::none())
        .referer(false)
        .no_proxy()
        .resolve_to_addrs(host, addresses)
        .user_agent("Tenax")
        .build()
        .map_err(|_| Problem::Failed)?;
    // Asked for uncompressed, so the start of the page can be read as it arrives.
    let mut request = client
        .get(url.clone())
        .header("Accept", "text/html,*/*")
        .header("Accept-Encoding", "identity");
    if let Some(origin) = origin {
        request = request.header("Origin", origin);
    }
    let mut response = request.send().await.map_err(problem)?;

    let mut reply = Reply {
        status: response.status().as_u16(),
        ..Reply::default()
    };
    for (name, value) in response.headers() {
        let value = String::from_utf8_lossy(value.as_bytes());
        if name == "set-cookie" {
            if reply.cookies.len() < MAX_COOKIES {
                reply.cookies.extend(Cookie::read(&value));
            }
        } else if reply.headers.len() < MAX_HEADERS {
            let value = value.chars().take(MAX_VALUE).collect();
            reply.headers.push((name.as_str().to_string(), value));
        }
    }

    let page = reply
        .first("content-type")
        .is_some_and(|kind| kind.to_ascii_lowercase().contains("html"));
    if read_body && page {
        let mut bytes = Vec::new();
        while bytes.len() < MAX_BODY {
            match response.chunk().await {
                Ok(Some(chunk)) => bytes.extend_from_slice(&chunk),
                Ok(None) => break,
                Err(_) => {
                    reply.cut_short = true;
                    break;
                }
            }
        }
        reply.cut_short |= bytes.len() >= MAX_BODY;
        bytes.truncate(MAX_BODY);
        reply.body = Some(String::from_utf8_lossy(&bytes).into_owned());
    }
    Ok(reply)
}
