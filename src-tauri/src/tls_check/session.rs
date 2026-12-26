// The only code in TLS Certificate that talks to the server. It makes a TLS handshake and nothing
// more: no web request is sent, nothing is downloaded and no redirect can happen, because the
// connection is closed as soon as the server's certificates have been read.
//
// The handshake is done by Windows' own secure channel (Schannel), so it trusts the same
// certificate authorities as a browser, including a workplace's.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use schannel::schannel_cred::{Direction, Protocol, SchannelCred};
use schannel::tls_stream::{self, HandshakeError};

use super::hello::{self, Connection};

// How long to wait for the connection, and then for each reply during the handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const REPLY_TIMEOUT: Duration = Duration::from_secs(8);
// How often a wait for a reply stops to see whether the check is still wanted.
const SLICE: Duration = Duration::from_millis(200);
// How much of what the server sent is kept, to read its first reply from.
const KEPT: usize = 32 * 1024;

// Where a failed attempt stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    // The server could not be reached at all.
    Connect,
    // The server answered, but the secure handshake did not finish.
    Handshake,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub stage: Stage,
    // The Windows error code, such as 0x800B0101, when Windows gave one.
    pub code: Option<u32>,
    pub text: String,
}

// A certificate, as the bytes it was sent in.
pub type Der = Vec<u8>;

// What a finished handshake gave.
#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    // The server's own certificate.
    pub certificate: Der,
    // Every certificate the server sent, its own first.
    pub sent: Vec<Der>,
    pub connection: Option<Connection>,
}

// Windows adds "(os error N)" to its message. The number is kept in `code`, so it is dropped here.
fn plain(text: String) -> String {
    match text.rfind(" (os error ") {
        Some(end) => text[..end].to_string(),
        None => text,
    }
}

fn failure(stage: Stage, error: &io::Error) -> Failure {
    Failure {
        stage,
        code: error.raw_os_error().map(|code| code as u32),
        text: plain(error.to_string()),
    }
}

// The connection to the server. It keeps what arrives, and gives up on a server that goes quiet
// or once `stop` says why the check is no longer wanted.
struct Watched<'a> {
    stream: TcpStream,
    stop: &'a dyn Fn() -> Option<String>,
    received: Vec<u8>,
}

impl Read for Watched<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let started = Instant::now();
        loop {
            if let Some(reason) = (self.stop)() {
                return Err(io::Error::other(reason));
            }
            match self.stream.read(buffer) {
                Ok(count) => {
                    let room = KEPT.saturating_sub(self.received.len());
                    self.received.extend_from_slice(&buffer[..count.min(room)]);
                    return Ok(count);
                }
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                {
                    if started.elapsed() >= REPLY_TIMEOUT {
                        return Err(io::Error::other("The server did not reply in time."));
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
}

impl Write for Watched<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

// Connects to one address and makes the handshake. With `verify` on, Windows checks the
// certificate as a browser would and the handshake fails if it is not trusted. With it off,
// nothing is checked and the certificates are only read, so they can be explained. Whatever it
// returns in that case is never to be treated as trusted.
pub fn handshake(
    addr: SocketAddr,
    host: &str,
    verify: bool,
    stop: &dyn Fn() -> Option<String>,
) -> Result<Answer, Failure> {
    let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
        .map_err(|error| failure(Stage::Connect, &error))?;
    let _ = stream.set_read_timeout(Some(SLICE));
    let _ = stream.set_write_timeout(Some(REPLY_TIMEOUT));
    let watched = Watched {
        stream,
        stop,
        received: Vec::new(),
    };

    let credential = SchannelCred::builder()
        .enabled_protocols(&[Protocol::Tls12, Protocol::Tls13])
        .acquire(Direction::Outbound)
        .map_err(|error| failure(Stage::Handshake, &error))?;
    let mut builder = tls_stream::Builder::new();
    builder.domain(host);
    if !verify {
        builder.accept_invalid_hostnames(true);
        builder.verify_callback(|_| Ok(()));
    }

    let tls = match builder.connect(credential, watched) {
        Ok(tls) => tls,
        Err(HandshakeError::Failure(error)) => return Err(failure(Stage::Handshake, &error)),
        Err(HandshakeError::Interrupted(_)) => {
            let error = io::Error::other("The server did not finish the handshake in time.");
            return Err(failure(Stage::Handshake, &error));
        }
    };

    let certificate = tls
        .peer_certificate()
        .map_err(|error| failure(Stage::Handshake, &error))?;
    let leaf = certificate.to_der().to_vec();
    let mut sent = vec![leaf.clone()];
    if let Some(store) = certificate.cert_store() {
        sent.extend(
            store
                .certs()
                .map(|other| other.to_der().to_vec())
                .filter(|der| *der != leaf),
        );
    }
    Ok(Answer {
        certificate: leaf,
        sent,
        connection: hello::read(&tls.get_ref().received),
    })
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, ToSocketAddrs};

    use super::*;

    // A server on this PC that accepts a connection and then says nothing.
    fn silent_server() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        (listener, addr)
    }

    #[test]
    fn a_wait_for_a_silent_server_ends_as_soon_as_the_check_is_not_wanted() {
        let (_server, addr) = silent_server();
        let started = Instant::now();
        let stop = || (started.elapsed() > Duration::from_millis(600)).then(|| "Stopped.".into());
        let failure = handshake(addr, "example.com", true, &stop).unwrap_err();
        assert_eq!(failure.stage, Stage::Handshake);
        assert_eq!(failure.text, "Stopped.");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn a_server_that_never_replies_is_given_up_on() {
        let (_server, addr) = silent_server();
        let started = Instant::now();
        let failure = handshake(addr, "example.com", true, &|| None).unwrap_err();
        assert_eq!(failure.text, "The server did not reply in time.");
        assert!(started.elapsed() >= REPLY_TIMEOUT);
    }

    // Makes real connections to public test servers. Nothing is sent but the handshake.
    // Run with: cargo test -- --ignored --nocapture
    #[test]
    #[ignore]
    fn prints_real_handshakes() {
        for host in [
            "example.com",
            "example.com",
            "expired.badssl.com",
            "self-signed.badssl.com",
            "untrusted-root.badssl.com",
            "wrong.host.badssl.com",
            "revoked.badssl.com",
            "incomplete-chain.badssl.com",
            "tls-v1-2.badssl.com",
            "1.1.1.1",
        ] {
            let addr = (host, 443).to_socket_addrs().unwrap().next().unwrap();
            println!("{host}");
            for verify in [true, false] {
                match handshake(addr, host, verify, &|| None) {
                    Ok(answer) => {
                        let built =
                            super::super::chain::build(&answer.certificate, &answer.sent, verify)
                                .map(|built| (built.certificates.len(), built.revocation));
                        println!(
                            "  verify={verify}: sent {}, {:?}, built {built:?}",
                            answer.sent.len(),
                            answer.connection
                        );
                    }
                    Err(error) => println!(
                        "  verify={verify}: {:?} {:x?} {}",
                        error.stage, error.code, error.text
                    ),
                }
            }
        }
    }
}
