// Asks Windows to build the chain from the server's certificate up to an authority, and whether
// any certificate in it has been revoked. Windows makes any requests this needs itself.

use super::session::Der;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Revocation {
    #[default]
    NotChecked,
    // Every certificate that can be revoked was checked, and none has been.
    Good,
    Revoked,
    // Windows could not find out, for example because the service did not answer.
    Unknown,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Built {
    // The chain Windows built, starting with the server's own certificate.
    pub certificates: Vec<Der>,
    pub revocation: Revocation,
}

// How long Windows may spend asking about revocation, in milliseconds.
#[cfg(windows)]
const REVOCATION_TIMEOUT_MS: u32 = 10_000;

// With `online` off, only what this PC already holds is used and revocation is not checked.
#[cfg(windows)]
pub fn build(leaf: &[u8], sent: &[Der], online: bool) -> Result<Built, String> {
    use windows::Win32::Security::Cryptography::*;
    use windows::core::PSTR;

    let failed = || "Windows could not build the certificate chain.".to_string();

    // Safety: every pointer read below belongs to the chain, context or store made here, and all
    // three are released after the last read.
    unsafe {
        let store = CertOpenStore(
            CERT_STORE_PROV_MEMORY,
            CERT_QUERY_ENCODING_TYPE(0),
            None,
            CERT_OPEN_STORE_FLAGS(0),
            None,
        )
        .map_err(|_| failed())?;
        for der in sent {
            // A certificate Windows cannot read is left out, and the chain is built without it.
            let _ = CertAddEncodedCertificateToStore(
                Some(store),
                X509_ASN_ENCODING,
                der,
                CERT_STORE_ADD_ALWAYS,
                None,
            );
        }
        let context = CertCreateCertificateContext(X509_ASN_ENCODING, leaf);
        if context.is_null() {
            let _ = CertCloseStore(Some(store), 0);
            return Err(failed());
        }

        // The chain is judged for use by a web server.
        let mut usages = [PSTR(szOID_PKIX_KP_SERVER_AUTH.0 as *mut u8)];
        let mut para = CERT_CHAIN_PARA {
            cbSize: size_of::<CERT_CHAIN_PARA>() as u32,
            ..Default::default()
        };
        para.RequestedUsage.dwType = USAGE_MATCH_TYPE_OR;
        para.RequestedUsage.Usage.cUsageIdentifier = 1;
        para.RequestedUsage.Usage.rgpszUsageIdentifier = usages.as_mut_ptr();
        para.dwUrlRetrievalTimeout = REVOCATION_TIMEOUT_MS;
        let flags = if online {
            CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
                | CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT
        } else {
            CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL
        };

        let mut chain = std::ptr::null_mut();
        let asked = CertGetCertificateChain(
            None,
            context,
            None,
            Some(store),
            &para,
            flags,
            None,
            &mut chain,
        );
        let result = match asked {
            Ok(()) if !chain.is_null() && (*chain).cChain > 0 => {
                let simple = &**(*chain).rgpChain;
                let certificates =
                    std::slice::from_raw_parts(simple.rgpElement, simple.cElement as usize)
                        .iter()
                        .map(|element| {
                            let cert = &*(**element).pCertContext;
                            std::slice::from_raw_parts(
                                cert.pbCertEncoded,
                                cert.cbCertEncoded as usize,
                            )
                            .to_vec()
                        })
                        .collect();
                let status = (*chain).TrustStatus.dwErrorStatus;
                let unknown = CERT_TRUST_REVOCATION_STATUS_UNKNOWN
                    | CERT_TRUST_IS_OFFLINE_REVOCATION
                    | CERT_TRUST_IS_PARTIAL_CHAIN;
                let revocation = if !online {
                    Revocation::NotChecked
                } else if status & CERT_TRUST_IS_REVOKED != 0 {
                    Revocation::Revoked
                } else if status & unknown != 0 {
                    Revocation::Unknown
                } else {
                    Revocation::Good
                };
                Ok(Built {
                    certificates,
                    revocation,
                })
            }
            _ => Err(failed()),
        };
        if !chain.is_null() {
            CertFreeCertificateChain(chain);
        }
        let _ = CertFreeCertificateContext(Some(context));
        let _ = CertCloseStore(Some(store), 0);
        result
    }
}
