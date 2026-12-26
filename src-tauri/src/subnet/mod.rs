// Subnet Calculator: the arithmetic of network ranges for IPv4 and IPv6. Nothing here reads this
// PC's network or sends anything, so the commands work with network access off.

#[cfg(test)]
mod tests;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use crate::ip_info::address::{classify, full_form};

const MAX_INPUT: usize = 128;
// Halving stops where a smaller network stops being useful: /30 for IPv4 and /64 for IPv6.
const SMALLEST_V4: u32 = 30;
const SMALLEST_V6: u32 = 64;
// The most groups the planner takes.
const MAX_GROUPS: usize = 64;

// An address and the length of its network part.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Net {
    value: u128,
    prefix: u32,
    // 32 for IPv4 and 128 for IPv6.
    width: u32,
}

impl Net {
    // The bits that are free to name devices, set to one.
    fn host_mask(self) -> u128 {
        u128::MAX
            .checked_shr(128 - self.width + self.prefix)
            .unwrap_or(0)
    }

    fn first(self) -> u128 {
        self.value & !self.host_mask()
    }

    fn last(self) -> u128 {
        self.value | self.host_mask()
    }

    fn address(self, value: u128) -> IpAddr {
        if self.width == 32 {
            IpAddr::V4(Ipv4Addr::from(value as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(value))
        }
    }

    fn cidr(self) -> String {
        format!("{}/{}", self.address(self.first()), self.prefix)
    }

    fn halves(self) -> Option<[Net; 2]> {
        let smallest = if self.width == 32 {
            SMALLEST_V4
        } else {
            SMALLEST_V6
        };
        if self.prefix >= smallest {
            return None;
        }
        let lower = Net {
            value: self.first(),
            prefix: self.prefix + 1,
            ..self
        };
        let upper = Net {
            value: lower.last() + 1,
            ..lower
        };
        Some([lower, upper])
    }
}

// Reads "address/prefix", or an IPv4 address with a mask such as 255.255.255.0.
pub fn parse(input: &str) -> Result<Net, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("Enter an address with its size, such as 192.168.1.10/24.".to_string());
    }
    if text.len() > MAX_INPUT {
        return Err("That is too long to be a network.".to_string());
    }
    let mut parts = text
        .split(|c: char| c == '/' || c.is_whitespace())
        .filter(|part| !part.is_empty());
    let (Some(address), size, None) = (parts.next(), parts.next(), parts.next()) else {
        return Err("Enter one address and one size.".to_string());
    };
    let address: IpAddr = address.parse().map_err(|_| {
        "That is not a valid IP address. Try 192.168.1.10/24 or 2001:db8::/48.".to_string()
    })?;
    let (value, width) = match address {
        IpAddr::V4(ip) => (u128::from(u32::from(ip)), 32),
        IpAddr::V6(ip) => (u128::from(ip), 128),
    };
    let Some(size) = size else {
        let example = if width == 32 { "/24" } else { "/64" };
        return Err(format!(
            "Add the size after the address, such as {example}."
        ));
    };
    let prefix = if width == 32 && size.contains('.') {
        let mask = u32::from(
            size.parse::<Ipv4Addr>()
                .map_err(|_| "That is not a valid mask.".to_string())?,
        );
        // A mask is a run of ones followed by a run of zeros.
        if mask.count_ones() != mask.leading_ones() {
            return Err("A mask has all its ones first, such as 255.255.255.0.".to_string());
        }
        mask.count_ones()
    } else {
        size.parse()
            .ok()
            .filter(|prefix| *prefix <= width && !size.starts_with('+'))
            .ok_or_else(|| format!("The size must be a number from 0 to {width}."))?
    };
    Ok(Net {
        value,
        prefix,
        width,
    })
}

// 1234567 as "1,234,567".
fn grouped(number: u128) -> String {
    let digits = number.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

// How many addresses `bits` free bits give. Very large counts are shortened.
fn count(bits: u32) -> String {
    if bits <= 40 {
        grouped(1 << bits)
    } else {
        let power = f64::from(bits) * std::f64::consts::LOG10_2;
        let lead = 10f64.powf(power.fract());
        format!("2^{bits} (about {lead:.1} × 10^{})", power.floor())
    }
}

// What kind of addresses a network holds, when both ends agree.
fn kind(net: Net) -> String {
    let first = classify(net.address(net.first()));
    let last = classify(net.address(net.last()));
    if first.kind == last.kind {
        first.kind.to_string()
    } else {
        "Mixed: covers more than one kind of address".to_string()
    }
}

#[derive(Serialize, Debug, PartialEq)]
pub struct Block {
    pub cidr: String,
    pub prefix: u32,
    pub range: String,
    pub size: String,
    pub can_split: bool,
}

fn block(net: Net) -> Block {
    Block {
        cidr: net.cidr(),
        prefix: net.prefix,
        range: format!("{} – {}", net.address(net.first()), net.address(net.last())),
        size: count(net.width - net.prefix),
        can_split: net.halves().is_some(),
    }
}

#[derive(Serialize)]
pub struct Row {
    pub label: &'static str,
    pub value: String,
}

fn row(label: &'static str, value: impl Into<String>) -> Row {
    Row {
        label,
        value: value.into(),
    }
}

#[derive(Serialize)]
pub struct Info {
    pub block: Block,
    pub rows: Vec<Row>,
    // The address as typed: 32 ones and zeros for IPv4, 32 hex digits for IPv6.
    pub digits: String,
    pub width: u32,
}

fn describe(net: Net) -> Info {
    let host_bits = net.width - net.prefix;
    let show = |value: u128| net.address(value).to_string();
    let mut rows = vec![row("Network", net.cidr())];
    let digits = if net.width == 32 {
        // /31 joins two devices directly and uses both addresses. /32 is a single address.
        let (from, to, usable) = match net.prefix {
            32 => (net.first(), net.first(), 1),
            31 => (net.first(), net.last(), 2),
            _ => (net.first() + 1, net.last() - 1, (1u128 << host_bits) - 2),
        };
        let mask = !net.host_mask() as u32;
        rows.extend([
            row(
                "Broadcast",
                if net.prefix >= 31 {
                    "None at this size".to_string()
                } else {
                    show(net.last())
                },
            ),
            row("First usable", show(from)),
            row("Last usable", show(to)),
            row("Usable addresses", grouped(usable)),
            row("All addresses", count(host_bits)),
            row("Mask", Ipv4Addr::from(mask).to_string()),
            row("Wildcard", Ipv4Addr::from(!mask).to_string()),
        ]);
        format!("{:032b}", net.value as u32)
    } else {
        let ip = Ipv6Addr::from(net.value);
        rows.extend([
            row("First address", show(net.first())),
            row("Last address", show(net.last())),
            row("All addresses", count(host_bits)),
            row("Short form", ip.to_string()),
            row("Full form", full_form(ip)),
        ]);
        if net.prefix <= 64 {
            rows.push(row("/64 networks inside", count(64 - net.prefix)));
        }
        format!("{:032x}", net.value)
    };
    rows.push(row("Address type", kind(net)));
    Info {
        block: block(net),
        rows,
        digits,
        width: net.width,
    }
}

// How the second network or address sits against the first.
fn relation(network: Net, other: Net) -> (bool, String) {
    let (a, b) = (network.cidr(), other.cidr());
    let single = other.prefix == other.width;
    let shown = if single {
        other.address(other.value).to_string()
    } else {
        b
    };
    if network.width != other.width {
        return (false, "One is IPv4 and the other IPv6.".to_string());
    }
    if other.first() >= network.first() && other.last() <= network.last() {
        (true, format!("{shown} is inside {a}."))
    } else if network.first() >= other.first() && network.last() <= other.last() {
        (false, format!("{shown} is larger and contains all of {a}."))
    } else {
        // Two networks of this kind are either nested or separate.
        (false, format!("{shown} is outside {a}."))
    }
}

#[derive(Serialize)]
pub struct Planned {
    pub wanted: u64,
    pub usable: String,
    pub block: Block,
}

#[derive(Serialize)]
pub struct Plan {
    pub subnets: Vec<Planned>,
    // What is left over, as whole networks.
    pub unused: Vec<String>,
}

// Fits one subnet to each group inside an IPv4 network, largest first, so none overlap and each
// starts on its own boundary.
fn plan(net: Net, groups: &[u64]) -> Result<Plan, String> {
    if net.width != 32 {
        return Err("The planner works with IPv4. IPv6 subnets are normally all /64.".to_string());
    }
    if groups.is_empty() || groups.len() > MAX_GROUPS || groups.contains(&0) {
        return Err(format!(
            "Enter between 1 and {MAX_GROUPS} groups, each with at least one device."
        ));
    }
    let mut sizes: Vec<(u64, u32)> = Vec::new();
    for &wanted in groups {
        // Two more addresses than devices, for the network and broadcast addresses.
        let bits = (2..=32)
            .find(|bits| (1u64 << bits) - 2 >= wanted)
            .ok_or_else(|| "A group is too large for IPv4.".to_string())?;
        sizes.push((wanted, bits));
    }
    sizes.sort_by(|a, b| b.cmp(a));

    let needed: u128 = sizes.iter().map(|(_, bits)| 1u128 << bits).sum();
    let room = 1u128 << (32 - net.prefix);
    if needed > room {
        return Err(format!(
            "These do not fit. They need {} addresses and {} has {}.",
            grouped(needed),
            net.cidr(),
            grouped(room)
        ));
    }

    let mut next = net.first();
    let subnets = sizes
        .into_iter()
        .map(|(wanted, bits)| {
            let subnet = Net {
                value: next,
                prefix: 32 - bits,
                width: 32,
            };
            next += 1 << bits;
            Planned {
                wanted,
                usable: grouped((1 << bits) - 2),
                block: block(subnet),
            }
        })
        .collect();

    let mut unused = Vec::new();
    while next <= net.last() {
        // The largest network that starts here and does not run past the end.
        let mut bits = next.trailing_zeros().min(32);
        while next + (1u128 << bits) - 1 > net.last() {
            bits -= 1;
        }
        unused.push(
            Net {
                value: next,
                prefix: 32 - bits,
                width: 32,
            }
            .cidr(),
        );
        next += 1u128 << bits;
    }
    Ok(Plan { subnets, unused })
}

// Called from the interface with invoke("subnet_info", { input }).
#[tauri::command]
pub fn subnet_info(input: String) -> Result<Info, String> {
    parse(&input).map(describe)
}

// Called from the interface with invoke("subnet_halves", { network }).
#[tauri::command]
pub fn subnet_halves(network: String) -> Result<Vec<Block>, String> {
    parse(&network)?
        .halves()
        .map(|halves| halves.map(block).into())
        .ok_or_else(|| "That network is not split any further.".to_string())
}

#[derive(Serialize)]
pub struct Relation {
    pub inside: bool,
    pub text: String,
}

// Called from the interface with invoke("subnet_relation", { network, other }). A second address
// without a size is taken as that one address.
#[tauri::command]
pub fn subnet_relation(network: String, other: String) -> Result<Relation, String> {
    let other = other.trim();
    let other = match other.parse::<IpAddr>() {
        Ok(ip) => format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }),
        Err(_) => other.to_string(),
    };
    let (inside, text) = relation(parse(&network)?, parse(&other)?);
    Ok(Relation { inside, text })
}

// Called from the interface with invoke("subnet_plan", { network, groups }).
#[tauri::command]
pub fn subnet_plan(network: String, groups: Vec<u64>) -> Result<Plan, String> {
    plan(parse(&network)?, &groups)
}
