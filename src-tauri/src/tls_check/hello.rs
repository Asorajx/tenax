// Reads what was agreed for a connection from the server's first reply, which is sent before
// anything is encrypted. There is no network code here, so it can be tested with plain bytes.

// What this one connection uses. It says nothing about what else the server would accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Connection {
    pub version: u16,
    pub cipher: u16,
    // The key exchange group, which TLS 1.3 states in the reply.
    pub group: Option<u16>,
}

const TLS_1_3: u16 = 0x0304;

// A server sends this in place of a random number to ask the client to start again.
const RETRY: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

fn number(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .fold(0, |total, byte| total << 8 | usize::from(*byte))
}

// Takes the next `length` bytes, or nothing when there are not that many.
fn take<'a>(data: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    let (first, rest) = data.split_at_checked(length)?;
    *data = rest;
    Some(first)
}

fn server_hello(mut body: &[u8]) -> Option<Connection> {
    let mut version = number(take(&mut body, 2)?) as u16;
    if take(&mut body, 32)? == RETRY {
        return None;
    }
    let session = number(take(&mut body, 1)?);
    take(&mut body, session)?;
    let cipher = number(take(&mut body, 2)?) as u16;
    take(&mut body, 1)?;
    let mut group = None;
    // TLS 1.3 names its real version in an extension.
    if let Some(length) = take(&mut body, 2) {
        let mut extensions = take(&mut body, number(length))?;
        while !extensions.is_empty() {
            let kind = number(take(&mut extensions, 2)?);
            let length = number(take(&mut extensions, 2)?);
            let value = take(&mut extensions, length)?;
            let first = value.get(..2).map(|bytes| number(bytes) as u16);
            match kind {
                43 => version = first?,
                51 => group = first,
                _ => {}
            }
        }
    }
    Some(Connection {
        version,
        cipher,
        group,
    })
}

// Looks through the bytes the server sent for its reply to the first message.
pub fn read(mut bytes: &[u8]) -> Option<Connection> {
    let mut messages = Vec::new();
    while let Some(header) = take(&mut bytes, 5) {
        let body = take(&mut bytes, number(&header[3..]))?;
        match header[0] {
            // Handshake messages, which may be split over several records.
            22 => messages.extend_from_slice(body),
            // A change of cipher, which carries nothing.
            20 => {}
            _ => break,
        }
        let mut rest = messages.as_slice();
        while let Some(start) = take(&mut rest, 4) {
            let Some(message) = take(&mut rest, number(&start[1..])) else {
                break;
            };
            if start[0] == 2
                && let Some(connection) = server_hello(message)
            {
                return Some(connection);
            }
        }
    }
    None
}

// The registered name of a cipher suite, for the ones Windows can agree to.
fn suite_name(cipher: u16) -> Option<&'static str> {
    Some(match cipher {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0xC02B => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xC02C => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xC02F => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xC030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xCCA8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xCCA9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0xC023 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        0xC024 => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        0xC027 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        0xC028 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        0xC009 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        0xC00A => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        0xC013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xC014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0x009E => "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        0x009F => "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        0x009C => "TLS_RSA_WITH_AES_128_GCM_SHA256",
        0x009D => "TLS_RSA_WITH_AES_256_GCM_SHA384",
        0x003C => "TLS_RSA_WITH_AES_128_CBC_SHA256",
        0x003D => "TLS_RSA_WITH_AES_256_CBC_SHA256",
        0x002F => "TLS_RSA_WITH_AES_128_CBC_SHA",
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
        _ => return None,
    })
}

fn group_name(group: u16) -> String {
    match group {
        0x001D => "X25519".to_string(),
        0x001E => "X448".to_string(),
        0x0017 => "P-256".to_string(),
        0x0018 => "P-384".to_string(),
        0x0019 => "P-521".to_string(),
        0x11EC => "X25519 with ML-KEM-768".to_string(),
        other => format!("group {other:#06x}"),
    }
}

impl Connection {
    pub fn version_name(&self) -> String {
        match self.version {
            TLS_1_3 => "TLS 1.3".to_string(),
            0x0303 => "TLS 1.2".to_string(),
            other => format!("Version {other:#06x}"),
        }
    }

    pub fn cipher_name(&self) -> String {
        suite_name(self.cipher)
            .map(str::to_string)
            .unwrap_or_else(|| format!("Not recognised ({:#06x})", self.cipher))
    }

    // Whether the keys are temporary, so that a server key stolen later does not unlock this
    // connection. None when it cannot be told.
    pub fn forward_secrecy(&self) -> Option<bool> {
        if self.version == TLS_1_3 {
            return self.group.map(|_| true);
        }
        let name = suite_name(self.cipher)?;
        Some(!name.starts_with("TLS_RSA_"))
    }

    pub fn key_exchange(&self) -> Option<String> {
        if self.version == TLS_1_3 {
            return self
                .group
                .map(|group| format!("Temporary keys, {}", group_name(group)));
        }
        let name = suite_name(self.cipher)?;
        Some(
            if name.starts_with("TLS_ECDHE_") {
                "ECDHE (temporary elliptic curve keys)"
            } else if name.starts_with("TLS_DHE_") {
                "DHE (temporary Diffie-Hellman keys)"
            } else {
                "RSA (the server's long-term key)"
            }
            .to_string(),
        )
    }

    // How the server proves who it is. TLS 1.3 leaves this out of the cipher suite.
    pub fn authentication(&self) -> Option<&'static str> {
        let name = suite_name(self.cipher)?;
        Some(if self.version == TLS_1_3 {
            "The certificate's key, chosen separately"
        } else if name.contains("ECDSA") {
            "ECDSA signature"
        } else {
            "RSA"
        })
    }

    pub fn encryption(&self) -> Option<&'static str> {
        let name = suite_name(self.cipher)?;
        Some(if name.contains("CHACHA20") {
            "ChaCha20-Poly1305"
        } else if name.contains("AES_128_GCM") {
            "AES-128 in GCM mode"
        } else if name.contains("AES_256_GCM") {
            "AES-256 in GCM mode"
        } else if name.contains("AES_128_CBC") {
            "AES-128 in CBC mode"
        } else {
            "AES-256 in CBC mode"
        })
    }

    // How a changed message is noticed.
    pub fn integrity(&self) -> Option<&'static str> {
        let name = suite_name(self.cipher)?;
        Some(if !name.contains("CBC") {
            "Built into the encryption"
        } else if name.ends_with("SHA384") {
            "HMAC with SHA-384"
        } else if name.ends_with("SHA256") {
            "HMAC with SHA-256"
        } else {
            "HMAC with SHA-1"
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![kind, 3, 3];
        out.extend((body.len() as u16).to_be_bytes());
        out.extend(body);
        out
    }

    fn hello(random: [u8; 32], cipher: u16, extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend(random);
        body.push(0);
        body.extend(cipher.to_be_bytes());
        body.push(0);
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut message = vec![2, 0];
        message.extend((body.len() as u16).to_be_bytes());
        message.extend(body);
        message
    }

    // supported_versions says TLS 1.3, and key_share names X25519.
    const TLS13: &[u8] = &[0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0, 0x1D];

    #[test]
    fn a_tls_1_3_reply_is_read_even_after_a_retry_request() {
        let mut bytes = record(22, &hello(RETRY, 0x1301, TLS13));
        bytes.extend(record(20, &[1]));
        bytes.extend(record(22, &hello([7; 32], 0x1302, TLS13)));
        let connection = read(&bytes).unwrap();
        assert_eq!(connection.version_name(), "TLS 1.3");
        assert_eq!(connection.cipher_name(), "TLS_AES_256_GCM_SHA384");
        assert_eq!(connection.forward_secrecy(), Some(true));
        assert_eq!(connection.key_exchange().unwrap(), "Temporary keys, X25519");
    }

    #[test]
    fn a_tls_1_2_reply_split_over_records_is_read() {
        let message = hello([7; 32], 0x009C, &[]);
        let mut bytes = record(22, &message[..10]);
        bytes.extend(record(22, &message[10..]));
        let connection = read(&bytes).unwrap();
        assert_eq!(connection.version_name(), "TLS 1.2");
        assert_eq!(connection.forward_secrecy(), Some(false));
        assert_eq!(connection.encryption(), Some("AES-128 in GCM mode"));
    }

    #[test]
    fn cut_off_or_unrelated_bytes_give_nothing() {
        let bytes = record(22, &hello([7; 32], 0x1301, TLS13));
        for length in 0..bytes.len() {
            assert_eq!(read(&bytes[..length]), None);
        }
        assert_eq!(read(&[0xFF; 64]), None);
    }
}
