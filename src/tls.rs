//! TLS client configuration.
//!
//! `--no-cert-check=true` in the Java client installs a trust-all `X509TrustManager`, but the
//! JDK wraps it and still checks the certificate against the host name (and the handshake
//! signature). [`JdkVerifier`] reproduces that: no chain or date validation, but the same
//! `HostnameChecker` rules, including the common-name fallback when no DNS SAN exists.
//!
//! In verifying mode the chain is validated by rustls against the platform trust store, and the
//! JDK host name rules are applied as a fallback when rustls only objects to the name, so
//! CN-only certificates behave as they do under the JDK.

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
};
use std::net::IpAddr;
use std::sync::Arc;

pub fn client_config(verify: bool) -> Arc<ClientConfig> {
    // ring is deprecated only for lacking post-quantum key exchange, which the JDK 17 client
    // did not offer either; it avoids a C/CMake toolchain.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let trust = if verify {
        platform_trust(&provider)
    } else {
        Trust::Anyone
    };
    let verifier = JdkVerifier {
        trust,
        algorithms: provider.signature_verification_algorithms,
    };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// The system trust store (honouring `SSL_CERT_FILE` and `SSL_CERT_DIR`), so a corporate CA
/// installed system-wide is trusted. With no usable roots every chain is rejected, as an empty
/// JDK trust store would.
fn platform_trust(provider: &Arc<CryptoProvider>) -> Trust {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    match WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build() {
        Ok(verifier) => Trust::Store(verifier),
        Err(_) => Trust::Nobody,
    }
}

#[derive(Debug)]
enum Trust {
    /// `--no-cert-check=true`: every chain is accepted, only the host name is checked.
    Anyone,
    Store(Arc<WebPkiServerVerifier>),
    Nobody,
}

#[derive(Debug)]
struct JdkVerifier {
    trust: Trust,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for JdkVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        match &self.trust {
            Trust::Anyone => {}
            Trust::Nobody => {
                return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
            }
            Trust::Store(inner) => {
                match inner.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                ) {
                    // The chain is fine; only the name needs the JDK's more lenient rules.
                    Err(Error::InvalidCertificate(
                        CertificateError::NotValidForName
                        | CertificateError::NotValidForNameContext { .. },
                    )) => {}
                    other => return other,
                }
            }
        }
        let host = match server_name {
            ServerName::DnsName(name) => name.as_ref().to_owned(),
            ServerName::IpAddress(ip) => IpAddr::from(*ip).to_string(),
            _ => return Err(Error::General("unsupported server name".into())),
        };
        if certificate_matches_host(end_entity.as_ref(), &host) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(CertificateError::NotValidForName))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

// --- sun.security.util.HostnameChecker (TYPE_TLS) -------------------------------------------

/// The names a certificate offers, as far as `HostnameChecker` looks at them.
#[derive(Debug, Default, PartialEq, Eq)]
struct CertNames {
    dns: Vec<String>,
    ips: Vec<IpAddr>,
    common_name: Option<String>,
}

fn certificate_matches_host(der: &[u8], host: &str) -> bool {
    let Some(names) = cert_names(der) else {
        return false;
    };
    names_match(&names, host)
}

fn names_match(names: &CertNames, host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return names.ips.contains(&ip);
    }
    if !valid_sni_name(host) {
        return false;
    }
    if !names.dns.is_empty() {
        return names.dns.iter().any(|t| is_matched(host, t));
    }
    match &names.common_name {
        Some(cn) if cn.is_ascii() => is_matched(host, cn),
        _ => false,
    }
}

/// `new SNIHostName(name)` accepts it.
fn valid_sni_name(name: &str) -> bool {
    !name.is_empty()
        && !name.ends_with('.')
        && name.split('.').all(|l| !l.is_empty() && l.len() <= 63)
}

fn is_matched(name: &str, template: &str) -> bool {
    if has_illegal_wildcard(template) || !valid_sni_name(&template.replace('*', "z")) {
        return false;
    }
    let name = name.to_lowercase();
    let template = template.to_lowercase();
    let name_labels: Vec<&str> = name.split('.').filter(|l| !l.is_empty()).collect();
    let template_labels: Vec<&str> = template.split('.').filter(|l| !l.is_empty()).collect();
    name_labels.len() == template_labels.len()
        && name_labels
            .iter()
            .zip(&template_labels)
            .all(|(n, t)| match_wildcards(n, t))
}

fn has_illegal_wildcard(template: &str) -> bool {
    if template == "*" || template == "*." {
        return true;
    }
    match template.rfind('*') {
        None => false,
        Some(last) => !template[last..].contains('.'),
    }
}

fn match_wildcards(name: &str, template: &str) -> bool {
    let Some(mut wildcard) = template.find('*') else {
        return name == template;
    };
    let mut name = name;
    let mut after = template;
    let mut beginning = true;
    loop {
        let before = &after[..wildcard];
        after = &after[wildcard + 1..];
        match name.find(before) {
            Some(at) if !beginning || at == 0 => name = &name[at + before.len()..],
            _ => return false,
        }
        beginning = false;
        match after.find('*') {
            Some(next) => wildcard = next,
            None => break,
        }
    }
    name.ends_with(after)
}

// --- the least X.509 needed to read those names ---------------------------------------------

/// Splits one DER element off the front: `(tag, content, rest)`.
fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7F);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        (
            rest[..n]
                .iter()
                .fold(0usize, |acc, &b| (acc << 8) | usize::from(b)),
            &rest[n..],
        )
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

fn elements(mut data: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let (tag, content, rest) = tlv(data)?;
        data = rest;
        Some((tag, content))
    })
}

const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];

fn cert_names(der: &[u8]) -> Option<CertNames> {
    let (_, cert, _) = tlv(der)?;
    let (_, tbs, _) = tlv(cert)?;
    let mut fields = elements(tbs).peekable();
    if fields.peek().is_some_and(|(tag, _)| *tag == 0xA0) {
        fields.next();
    }
    // serial, signature algorithm, issuer, validity, subject
    let subject = fields.nth(4)?.1;
    let mut names = CertNames::default();
    // the most specific (last) common name wins
    for (_, rdn) in elements(subject) {
        for (_, attribute) in elements(rdn) {
            let mut parts = elements(attribute);
            if let (Some((0x06, OID_COMMON_NAME)), Some((tag, value))) =
                (parts.next(), parts.next())
            {
                names.common_name = decode_directory_string(tag, value);
            }
        }
    }
    for (tag, content) in fields {
        if tag != 0xA3 {
            continue;
        }
        let (_, extensions, _) = tlv(content)?;
        for (_, extension) in elements(extensions) {
            let mut parts = elements(extension);
            let Some((0x06, oid)) = parts.next() else {
                continue;
            };
            if oid != OID_SUBJECT_ALT_NAME {
                continue;
            }
            let value = parts.find(|(tag, _)| *tag == 0x04)?.1;
            let (_, general_names, _) = tlv(value)?;
            for (tag, content) in elements(general_names) {
                match (tag, content.len()) {
                    (0x82, _) => names
                        .dns
                        .push(String::from_utf8_lossy(content).into_owned()),
                    (0x87, 4) => {
                        let octets: [u8; 4] = content.try_into().ok()?;
                        names.ips.push(IpAddr::from(octets));
                    }
                    (0x87, 16) => {
                        let octets: [u8; 16] = content.try_into().ok()?;
                        names.ips.push(IpAddr::from(octets));
                    }
                    _ => {}
                }
            }
        }
    }
    Some(names)
}

fn decode_directory_string(tag: u8, value: &[u8]) -> Option<String> {
    match tag {
        0x1E => {
            let units: Vec<u16> = value
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            String::from_utf16(&units).ok()
        }
        0x0C | 0x13 | 0x16 | 0x14 => Some(String::from_utf8_lossy(value).into_owned()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(dns: &[&str], cn: Option<&str>) -> CertNames {
        CertNames {
            dns: dns.iter().map(|s| s.to_string()).collect(),
            ips: vec![],
            common_name: cn.map(str::to_owned),
        }
    }

    #[test]
    fn san_exact_and_case_insensitive() {
        let n = names(&["vpn.example.com"], Some("ignored"));
        assert!(names_match(&n, "vpn.example.com"));
        assert!(names_match(&n, "VPN.Example.COM"));
        assert!(!names_match(&n, "other.example.com"));
        assert!(!names_match(&n, "ignored"));
    }

    #[test]
    fn common_name_is_used_only_without_dns_sans() {
        assert!(names_match(&names(&[], Some("localhost")), "localhost"));
        assert!(!names_match(
            &names(&["other"], Some("localhost")),
            "localhost"
        ));
        assert!(!names_match(&names(&[], None), "localhost"));
    }

    #[test]
    fn wildcards_follow_the_jdk() {
        let n = names(&["*.example.com"], None);
        assert!(names_match(&n, "vpn.example.com"));
        assert!(!names_match(&n, "a.b.example.com"));
        assert!(!names_match(&n, "example.com"));
        // a wildcard may be part of a label ...
        assert!(names_match(
            &names(&["v*n.example.com"], None),
            "vpn.example.com"
        ));
        // ... but must be followed by a dot somewhere, and not stand alone
        assert!(!names_match(&names(&["l*t"], None), "localhost"));
        assert!(!names_match(&names(&["*"], None), "localhost"));
        assert!(!names_match(&names(&["*."], None), "localhost"));
    }

    #[test]
    fn ip_hosts_need_an_ip_san() {
        let mut n = names(&["127.0.0.1"], Some("127.0.0.1"));
        assert!(!names_match(&n, "127.0.0.1"));
        n.ips.push("127.0.0.1".parse().unwrap());
        assert!(names_match(&n, "127.0.0.1"));
        n.ips.push("::1".parse().unwrap());
        assert!(names_match(&n, "[::1]"));
    }

    #[test]
    fn trailing_dot_hosts_are_rejected() {
        assert!(!names_match(&names(&["a.example"], None), "a.example."));
    }

    #[test]
    fn names_come_out_of_a_real_certificate() {
        let mut params =
            rcgen::CertificateParams::new(vec!["a.example".into(), "*.b.example".into()]).unwrap();
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress("10.1.2.3".parse().unwrap()));
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "the-cn");
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let parsed = cert_names(cert.der()).unwrap();
        assert_eq!(parsed.dns, ["a.example", "*.b.example"]);
        assert_eq!(parsed.ips, ["10.1.2.3".parse::<IpAddr>().unwrap()]);
        assert_eq!(parsed.common_name.as_deref(), Some("the-cn"));
        assert!(certificate_matches_host(cert.der(), "x.b.example"));
        assert!(certificate_matches_host(cert.der(), "10.1.2.3"));
        assert!(!certificate_matches_host(cert.der(), "the-cn"));
    }

    #[test]
    fn a_certificate_without_sans_falls_back_to_the_common_name() {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "localhost");
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        assert!(certificate_matches_host(cert.der(), "localhost"));
        assert!(!certificate_matches_host(cert.der(), "elsewhere"));
    }
}
