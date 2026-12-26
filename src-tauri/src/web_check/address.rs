// Turns what was typed into the addresses to ask for, with no network code.

use url::Url;

use crate::ip_info::external::printable;

const MAX_INPUT: usize = 2048;

// Reads a site name or web address. The result is the https address that would be asked for: the
// home page, or with `page` on, the page itself. A sign-in name, a password and the part after #
// are always dropped.
pub fn parse(input: &str, page: bool) -> Result<Url, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("Enter a website to check, such as example.com.".to_string());
    }
    if text.len() > MAX_INPUT {
        return Err("That is too long to be a web address.".to_string());
    }
    if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("A web address has no spaces. Enter one address at a time.".to_string());
    }
    let with_scheme = if text.contains("://") {
        text.to_string()
    } else {
        format!("https://{text}")
    };
    let mut url =
        Url::parse(&with_scheme).map_err(|_| "That is not a web address Tenax can read.")?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("Tenax only checks http and https websites.".to_string());
    }
    if url.port().is_some_and(|port| port != 80 && port != 443) {
        return Err("Tenax only checks websites on the standard ports, 80 and 443.".to_string());
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("That address has no website name.".to_string());
    }
    let cannot = |_| "That address cannot be used.".to_string();
    url.set_scheme("https").map_err(cannot)?;
    url.set_port(None).map_err(cannot)?;
    url.set_username("").map_err(cannot)?;
    url.set_password(None).map_err(cannot)?;
    url.set_fragment(None);
    if !page {
        url.set_path("/");
        url.set_query(None);
    }
    Ok(url)
}

// An address as it is shown in results and logs. What follows ? can hold keys, so it is left out.
pub fn shown(url: &Url) -> String {
    let mut plain = url.clone();
    let query = plain.query().is_some();
    plain.set_query(None);
    plain.set_fragment(None);
    let _ = plain.set_username("");
    let _ = plain.set_password(None);
    let text = printable(plain.as_str(), 200);
    if query { format!("{text}?…") } else { text }
}
