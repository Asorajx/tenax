use super::*;

fn value(input: &str, label: &str) -> String {
    subnet_info(input.to_string())
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.label == label)
        .unwrap_or_else(|| panic!("no {label} row"))
        .value
}

#[test]
fn works_out_an_ordinary_ipv4_network() {
    for input in ["192.168.1.10/24", " 192.168.1.10 255.255.255.0 "] {
        assert_eq!(value(input, "Network"), "192.168.1.0/24");
        assert_eq!(value(input, "Broadcast"), "192.168.1.255");
        assert_eq!(value(input, "First usable"), "192.168.1.1");
        assert_eq!(value(input, "Last usable"), "192.168.1.254");
        assert_eq!(value(input, "Usable addresses"), "254");
        assert_eq!(value(input, "Mask"), "255.255.255.0");
        assert_eq!(value(input, "Wildcard"), "0.0.0.255");
        assert_eq!(value(input, "Address type"), "Private address");
    }
    let info = subnet_info("192.168.1.10/24".to_string()).unwrap();
    assert_eq!(info.digits, "11000000101010000000000100001010");
}

#[test]
fn handles_the_smallest_and_largest_ipv4_networks() {
    assert_eq!(value("10.0.0.1/32", "Usable addresses"), "1");
    assert_eq!(value("10.0.0.1/32", "First usable"), "10.0.0.1");
    assert_eq!(value("10.0.0.1/31", "Usable addresses"), "2");
    assert_eq!(value("10.0.0.1/31", "First usable"), "10.0.0.0");
    assert_eq!(value("10.0.0.1/31", "Broadcast"), "None at this size");
    assert_eq!(value("10.0.0.1/0", "Network"), "0.0.0.0/0");
    assert_eq!(value("10.0.0.1/0", "All addresses"), "4,294,967,296");
    assert!(value("10.0.0.1/0", "Address type").starts_with("Mixed"));
}

#[test]
fn works_out_ipv6_networks() {
    assert_eq!(
        value("2001:db8:abcd::1/48", "Network"),
        "2001:db8:abcd::/48"
    );
    assert_eq!(
        value("2001:db8:abcd::1/48", "Last address"),
        "2001:db8:abcd:ffff:ffff:ffff:ffff:ffff"
    );
    assert_eq!(value("2001:db8::/48", "/64 networks inside"), "65,536");
    assert_eq!(value("::1/128", "All addresses"), "1");
    assert!(value("::/0", "All addresses").starts_with("2^128 (about 3.4"));
}

#[test]
fn says_what_is_wrong_with_bad_input() {
    for input in [
        "",
        "192.168.1.10",
        "192.168.1.10/33",
        "192.168.1.10/-1",
        "192.168.1.10/+8",
        "192.168.1.10/255.0.255.0",
        "192.168.1.300/24",
        "example.com/24",
        "2001:db8::/129",
        "10.0.0.0/8 extra",
    ] {
        assert!(subnet_info(input.to_string()).is_err(), "{input}");
    }
    assert!(parse("192.168.1.10").unwrap_err().contains("/24"));
}

#[test]
fn halves_a_network_until_the_smallest_useful_size() {
    let halves = subnet_halves("192.168.1.0/24".to_string()).unwrap();
    let names: Vec<&str> = halves.iter().map(|half| half.cidr.as_str()).collect();
    assert_eq!(names, ["192.168.1.0/25", "192.168.1.128/25"]);
    assert_eq!(
        subnet_halves("0.0.0.0/0".to_string()).unwrap()[1].cidr,
        "128.0.0.0/1"
    );
    assert_eq!(
        subnet_halves("::/0".to_string()).unwrap()[1].cidr,
        "8000::/1"
    );
    assert!(subnet_halves("10.0.0.0/30".to_string()).is_err());
    assert!(subnet_halves("2001:db8::/64".to_string()).is_err());
}

#[test]
fn says_whether_something_is_inside() {
    let check =
        |other: &str| subnet_relation("192.168.1.0/24".to_string(), other.to_string()).unwrap();
    assert!(check("192.168.1.77").inside);
    assert!(check("192.168.1.64/26").inside);
    assert!(!check("192.168.2.1").inside);
    assert!(check("192.168.0.0/16").text.contains("contains all of"));
    assert!(check("2001:db8::1").text.contains("IPv6"));
}

#[test]
fn plans_subnets_that_fit_without_overlapping() {
    let plan = subnet_plan("192.168.1.0/24".to_string(), vec![10, 50, 20]).unwrap();
    let blocks: Vec<&str> = plan
        .subnets
        .iter()
        .map(|subnet| subnet.block.cidr.as_str())
        .collect();
    assert_eq!(
        blocks,
        ["192.168.1.0/26", "192.168.1.64/27", "192.168.1.96/28"]
    );
    assert_eq!(plan.unused, ["192.168.1.112/28", "192.168.1.128/25"]);
    // 62 devices fit a /26. 63 need the next size up.
    let one = |count| {
        subnet_plan("10.0.0.0/24".to_string(), vec![count]).map(|p| p.subnets[0].block.prefix)
    };
    assert_eq!(one(62), Ok(26));
    assert_eq!(one(63), Ok(25));
    assert_eq!(one(254), Ok(24));
    assert!(one(255).is_err());
    assert!(one(0).is_err());
    assert!(one(u64::MAX).is_err());
    assert!(subnet_plan("2001:db8::/48".to_string(), vec![5]).is_err());
    // The whole of IPv4 does not overflow.
    let all = subnet_plan("0.0.0.0/0".to_string(), vec![1]).unwrap();
    assert_eq!(all.unused.last().unwrap(), "128.0.0.0/1");
}
