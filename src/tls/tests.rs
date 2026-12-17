//! TLS client tests: RFC 8448 traces, negative handshakes, X.509 path validation against real
//! certificate chains, and (ignored) live connections.

use super::conn::{HelloParams, client_handshake};
use super::der::days_from_civil;
use super::keyschedule::CipherSuite;
use super::record::RecordCipher;
use super::verify::{RootStore, VerifyError, verify_chain};
use super::x509::Certificate;
use super::{Alert, Config, Error, Verification};
use std::io::{self, Read, Write};

// ---- RFC 8448 trace helpers ---------------------------------------------------------------

const SIMPLE: &str = include_str!("testdata/rfc8448_simple_1rtt.txt");
const HRR: &str = include_str!("testdata/rfc8448_hello_retry.txt");

/// Returns the bytes of `item` under the `nth` occurrence of section `label` in an RFC 8448
/// trace (page headers and footers between hex lines are skipped).
fn trace(text: &str, label: &str, nth: usize, item: &str) -> Vec<u8> {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.trim() == label)
        .nth(nth)
        .unwrap_or_else(|| panic!("label {label:?} #{nth} not found"))
        .0;
    let mut i = start + 1;
    loop {
        let l = lines
            .get(i)
            .unwrap_or_else(|| panic!("item {item:?} not found under {label:?}"));
        if l.starts_with("   {") {
            panic!("item {item:?} not found under {label:?}");
        }
        if l.trim().starts_with(&format!("{item} (")) {
            break;
        }
        i += 1;
    }
    let head = lines[i].trim();
    let n: usize = head[item.len() + 2..]
        .split(' ')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let mut out = Vec::with_capacity(n);
    let mut first = head.split_once("):").unwrap().1.to_string();
    loop {
        for tok in first.split_whitespace() {
            if out.len() < n && tok.len() == 2 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
                out.push(u8::from_str_radix(tok, 16).unwrap());
            }
        }
        if out.len() == n {
            return out;
        }
        i += 1;
        first = lines[i].to_string();
    }
}

/// An in-memory transport: serves `input` in small chunks and records everything written.
struct Mock {
    input: Vec<u8>,
    pos: usize,
    chunk: usize,
    output: Vec<u8>,
    /// Also records writes here, so tests can inspect them after a failed handshake.
    log: Option<std::rc::Rc<std::cell::RefCell<Vec<u8>>>>,
}

impl Mock {
    fn new(input: Vec<u8>) -> Self {
        Mock {
            input,
            pos: 0,
            chunk: 7,
            output: Vec::new(),
            log: None,
        }
    }
}

impl Read for Mock {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.chunk).min(self.input.len() - self.pos);
        buf[..n].copy_from_slice(&self.input[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Write for Mock {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.extend_from_slice(buf);
        if let Some(log) = &self.log {
            log.borrow_mut().extend_from_slice(buf);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn insecure_config() -> Config {
    Config {
        verification: Verification::InsecureForTests,
        ..Config::default()
    }
}

fn simple_params() -> HelloParams {
    let ch = trace(
        SIMPLE,
        "{client}  construct a ClientHello handshake message:",
        0,
        "ClientHello",
    );
    let key = trace(
        SIMPLE,
        "{client}  create an ephemeral x25519 key pair:",
        0,
        "private key",
    );
    HelloParams {
        random: ch[6..38].try_into().unwrap(),
        session_id: Vec::new(),
        x25519_secret: key.try_into().unwrap(),
        p256_secret: [1; 32],
        client_hello_overrides: vec![ch],
    }
}

fn simple_records() -> (Vec<u8>, Vec<u8>) {
    let sh = trace(
        SIMPLE,
        "{server}  send handshake record:",
        0,
        "complete record",
    );
    let flight = trace(
        SIMPLE,
        "{server}  send handshake record:",
        1,
        "complete record",
    );
    (sh, flight)
}

fn s(label: &str) -> String {
    label.to_string()
}

fn simple_secret(name: &str) -> Vec<u8> {
    let (label, item) = match name {
        "handshake" => (s("{server}  extract secret \"handshake\":"), "secret"),
        "master" => (s("{server}  extract secret \"master\":"), "secret"),
        other => (
            format!("{{server}}  derive secret \"tls13 {other}\":"),
            "expanded",
        ),
    };
    trace(SIMPLE, &label, 0, item)
}

/// Decrypts the server's encrypted handshake flight, lets `edit` change the plaintext, and
/// re-encrypts it under the same key.
fn rewrite_flight(flight: &[u8], edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let secret = simple_secret("s hs traffic");
    let mut dec = RecordCipher::new(CipherSuite::Aes128GcmSha256, &secret);
    let (ct, mut pt) = dec.open(&flight[..5], &flight[5..]).unwrap();
    assert_eq!(ct, 22);
    edit(&mut pt);
    RecordCipher::new(CipherSuite::Aes128GcmSha256, &secret)
        .seal(22, &pt)
        .unwrap()
}

fn handshake_with(input: Vec<u8>) -> Result<super::TlsStream<Mock>, Error> {
    client_handshake(
        Mock::new(input),
        "server",
        &insecure_config(),
        simple_params(),
    )
}

fn protocol_alert(r: Result<super::TlsStream<Mock>, Error>) -> (Alert, String) {
    match r {
        Err(Error::Protocol { alert, message }) => (alert, message),
        other => panic!("expected protocol error, got {other:?}"),
    }
}

// ---- RFC 8448 section 3: simple 1-RTT handshake ---------------------------------------------

#[test]
fn rfc8448_simple_1rtt() {
    let (sh, flight) = simple_records();
    let nst = trace(
        SIMPLE,
        "{server}  send handshake record:",
        2,
        "complete record",
    );
    let app = trace(
        SIMPLE,
        "{server}  send application_data record:",
        0,
        "complete record",
    );
    let alert = trace(SIMPLE, "{server}  send alert record:", 0, "complete record");
    let input = [sh, flight, nst, app, alert].concat();

    let mut conn = handshake_with(input).expect("handshake");
    for name in [
        "handshake",
        "c hs traffic",
        "s hs traffic",
        "master",
        "c ap traffic",
        "s ap traffic",
    ] {
        let got = &conn.secrets.iter().find(|(n, _)| *n == name).unwrap().1;
        assert_eq!(got, &simple_secret(name), "secret {name}");
    }
    let ch_rec = trace(
        SIMPLE,
        "{client}  send handshake record:",
        0,
        "complete record",
    );
    let fin_rec = trace(
        SIMPLE,
        "{client}  send handshake record:",
        1,
        "complete record",
    );
    assert_eq!(
        conn.get_ref().output,
        [ch_rec.clone(), fin_rec.clone()].concat()
    );
    assert_eq!(conn.cipher_suite(), CipherSuite::Aes128GcmSha256);
    assert_eq!(conn.negotiated_alpn(), None);
    assert_eq!(conn.peer_certificates().len(), 1);

    // Client application data, byte-exact.
    let payload: Vec<u8> = (0u8..50).collect();
    conn.write_all(&payload).unwrap();
    let client_app = trace(
        SIMPLE,
        "{client}  send application_data record:",
        0,
        "complete record",
    );
    assert_eq!(
        &conn.get_ref().output[ch_rec.len() + fin_rec.len()..],
        &client_app[..]
    );

    // NewSessionTicket is consumed silently; then the server's data and close_notify.
    let mut got = Vec::new();
    conn.read_to_end(&mut got).unwrap();
    assert_eq!(got, payload);
    assert_eq!(conn.read(&mut [0u8; 8]).unwrap(), 0);

    let before = conn.get_ref().output.len();
    conn.shutdown().unwrap();
    let client_alert = trace(SIMPLE, "{client}  send alert record:", 0, "complete record");
    assert_eq!(&conn.get_ref().output[before..], &client_alert[..]);
    assert!(conn.write(b"x").is_err());
}

// ---- RFC 8448 section 5: HelloRetryRequest ----------------------------------------------------

#[test]
fn rfc8448_hello_retry_request() {
    let ch1 = trace(
        HRR,
        "{client}  construct a ClientHello handshake message:",
        0,
        "ClientHello",
    );
    let ch2 = trace(
        HRR,
        "{client}  construct a ClientHello handshake message:",
        1,
        "ClientHello",
    );
    let x = trace(
        HRR,
        "{client}  create an ephemeral x25519 key pair:",
        0,
        "private key",
    );
    let p = trace(
        HRR,
        "{client}  create an ephemeral P-256 key pair:",
        0,
        "private key",
    );
    let params = HelloParams {
        random: ch1[6..38].try_into().unwrap(),
        session_id: Vec::new(),
        x25519_secret: x.try_into().unwrap(),
        p256_secret: p.try_into().unwrap(),
        client_hello_overrides: vec![ch1, ch2],
    };
    let input: Vec<u8> = (0..3)
        .flat_map(|i| {
            trace(
                HRR,
                "{server}  send handshake record:",
                i,
                "complete record",
            )
        })
        .chain(trace(
            HRR,
            "{server}  send alert record:",
            0,
            "complete record",
        ))
        .collect();
    let mut conn = client_handshake(Mock::new(input), "server", &insecure_config(), params)
        .expect("handshake");
    let want: Vec<u8> = (0..3)
        .flat_map(|i| {
            trace(
                HRR,
                "{client}  send handshake record:",
                i,
                "complete record",
            )
        })
        .collect();
    assert_eq!(conn.get_ref().output, want);
    let c_ap = trace(
        HRR,
        "{server}  derive secret \"tls13 c ap traffic\":",
        0,
        "expanded",
    );
    assert_eq!(
        conn.secrets
            .iter()
            .find(|(n, _)| *n == "c ap traffic")
            .unwrap()
            .1,
        c_ap
    );
    assert_eq!(conn.read(&mut [0u8; 4]).unwrap(), 0);
    let before = conn.get_ref().output.len();
    conn.shutdown().unwrap();
    let alert = trace(HRR, "{client}  send alert record:", 0, "complete record");
    assert_eq!(&conn.get_ref().output[before..], &alert[..]);
}

// ---- negative handshakes ----------------------------------------------------------------------

#[test]
fn tampered_record_is_rejected() {
    let (sh, mut flight) = simple_records();
    flight[100] ^= 1;
    let (alert, _) = protocol_alert(handshake_with([sh, flight].concat()));
    assert_eq!(alert, Alert::BAD_RECORD_MAC);
}

#[test]
fn bad_certificate_verify_signature_is_rejected() {
    let (sh, flight) = simple_records();
    // Flip a byte inside the CertificateVerify signature (it precedes the 36-byte Finished).
    let flight = rewrite_flight(&flight, |pt| {
        let i = pt.len() - 36 - 10;
        pt[i] ^= 0x40;
    });
    let (alert, msg) = protocol_alert(handshake_with([sh, flight].concat()));
    assert_eq!(alert, Alert::DECRYPT_ERROR);
    assert!(msg.contains("invalid signature"), "{msg}");
}

#[test]
fn bad_server_finished_is_rejected() {
    let (sh, flight) = simple_records();
    let flight = rewrite_flight(&flight, |pt| {
        let last = pt.len() - 1;
        pt[last] ^= 1;
    });
    let (alert, msg) = protocol_alert(handshake_with([sh, flight].concat()));
    assert_eq!(alert, Alert::DECRYPT_ERROR);
    assert_eq!(msg, "invalid server finished hash");
}

#[test]
fn unsolicited_alpn_is_rejected() {
    let (sh, flight) = simple_records();
    let flight = rewrite_flight(&flight, |pt| {
        // Replace EncryptedExtensions (40 bytes) with one carrying ALPN "h2".
        let ext = [0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2'];
        let mut ee = vec![
            0x08,
            0x00,
            0x00,
            (ext.len() + 2) as u8,
            0x00,
            ext.len() as u8,
        ];
        ee.extend_from_slice(&ext);
        pt.splice(..40, ee);
    });
    let (alert, _) = protocol_alert(handshake_with([sh, flight].concat()));
    assert_eq!(alert, Alert::UNSUPPORTED_EXTENSION);
}

fn server_hello_record(session_id: &[u8], random: [u8; 32], suite: u16, exts: &[u8]) -> Vec<u8> {
    let mut b = vec![0x03, 0x03];
    b.extend_from_slice(&random);
    b.push(session_id.len() as u8);
    b.extend_from_slice(session_id);
    b.extend_from_slice(&suite.to_be_bytes());
    b.push(0);
    b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    b.extend_from_slice(exts);
    let msg = super::handshake::message(2, &b);
    super::record::plaintext_record(22, 0x0303, &msg)
}

#[test]
fn tls12_server_hello_gives_clear_error() {
    let mut b = vec![0x03, 0x03];
    b.extend_from_slice(&[9u8; 32]);
    b.push(0);
    b.extend_from_slice(&[0xc0, 0x2f, 0x00]);
    let rec = super::record::plaintext_record(22, 0x0303, &super::handshake::message(2, &b));
    match handshake_with(rec) {
        Err(e @ Error::Tls12Only) => assert!(e.to_string().contains("only TLS 1.3")),
        other => panic!("expected Tls12Only, got {other:?}"),
    }
}

#[test]
fn low_order_x25519_share_is_rejected() {
    let mut exts = vec![
        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20,
    ];
    exts.extend_from_slice(&[0u8; 32]);
    let rec = server_hello_record(&[], [3; 32], 0x1301, &exts);
    let (alert, _) = protocol_alert(handshake_with(rec));
    assert_eq!(alert, Alert::ILLEGAL_PARAMETER);
}

#[test]
fn hello_retry_request_errors() {
    let hrr_random = super::handshake::HRR_RANDOM;
    // HRR asking for the group we already sent.
    let exts = [
        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x00, 0x1d,
    ];
    let (alert, _) = protocol_alert(handshake_with(server_hello_record(
        &[],
        hrr_random,
        0x1301,
        &exts,
    )));
    assert_eq!(alert, Alert::ILLEGAL_PARAMETER);

    // Two HRRs in a row.
    let exts = [
        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x00, 0x17,
    ];
    let rec = server_hello_record(&[], hrr_random, 0x1301, &exts);
    let mut conn_out = Mock::new([rec.clone(), rec].concat());
    conn_out.chunk = 1000;
    let r = client_handshake(conn_out, "server", &insecure_config(), simple_params());
    let (alert, _) = protocol_alert(r);
    assert_eq!(alert, Alert::UNEXPECTED_MESSAGE);
}

#[test]
fn hello_retry_request_sends_p256_share_and_cookie() {
    let hrr_random = super::handshake::HRR_RANDOM;
    let exts = [
        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x00, 0x17, 0x00, 0x2c, 0x00,
        0x05, 0x00, 0x03, b'c', b'k', b'y',
    ];
    let rec = server_hello_record(&[5; 32], hrr_random, 0x1302, &exts);
    let mut params = HelloParams::random();
    params.session_id = vec![5; 32];
    let p256 = crate::crypto::p256_public(&params.p256_secret);
    let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut mock = Mock::new(rec);
    mock.log = Some(log.clone());
    let err = client_handshake(mock, "example.com", &insecure_config(), params).unwrap_err();
    assert!(
        matches!(err, Error::Io(ref e) if e.kind() == io::ErrorKind::UnexpectedEof),
        "{err:?}"
    );

    // Output: ClientHello1 (0x0301), compatibility CCS, ClientHello2 (0x0303).
    let out = log.borrow().clone();
    let mut records = Vec::new();
    let mut i = 0;
    while i < out.len() {
        let len = usize::from(u16::from_be_bytes([out[i + 3], out[i + 4]]));
        records.push(out[i..i + 5 + len].to_vec());
        i += 5 + len;
    }
    assert_eq!(records.len(), 3);
    assert_eq!(&records[0][..3], &[22, 3, 1]);
    assert_eq!(records[1], vec![20, 3, 3, 0, 1, 1]);
    assert_eq!(&records[2][..3], &[22, 3, 3]);
    let ch2 = &records[2][5..];
    let sent = super::handshake::parse_client_hello(ch2).unwrap();
    assert!(sent.extensions.contains(&44));
    // cookie extension body: 00 03 'c' 'k' 'y'
    assert!(
        ch2.windows(9)
            .any(|w| w == [0x00, 0x2c, 0x00, 0x05, 0x00, 0x03, b'c', b'k', b'y'])
    );
    // key_share now carries exactly one P-256 share.
    let mut ks = vec![0x00, 0x33, 0x00, 0x47, 0x00, 0x45, 0x00, 0x17, 0x00, 0x41];
    ks.extend_from_slice(&p256);
    assert!(ch2.windows(ks.len()).any(|w| w == ks.as_slice()));
}

#[test]
fn non_tls_server_is_detected() {
    let (_, msg) = protocol_alert(handshake_with(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec()));
    assert_eq!(msg, "first record does not look like a TLS handshake");
}

#[test]
fn alert_before_server_hello_is_reported() {
    match handshake_with(vec![21, 3, 3, 0, 2, 2, 40]) {
        Err(e @ Error::HelloRejected(Alert::HANDSHAKE_FAILURE)) => {
            assert!(
                e.to_string()
                    .starts_with("remote error: tls: handshake failure")
            )
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn oversized_plaintext_record_is_rejected() {
    let mut rec = vec![22, 3, 3, 0x40, 0x01];
    rec.extend(std::iter::repeat_n(0u8, 0x4001));
    let (alert, _) = protocol_alert(handshake_with(rec));
    assert_eq!(alert, Alert::RECORD_OVERFLOW);
    let rec = vec![22, 3, 3, 0x48, 0x01];
    let (alert, _) = protocol_alert(handshake_with(rec));
    assert_eq!(alert, Alert::RECORD_OVERFLOW);
}

#[test]
fn invalid_server_names() {
    for name in ["", "a..b", "bad host", "x".repeat(64).as_str()] {
        let r = client_handshake(
            Mock::new(Vec::new()),
            name,
            &insecure_config(),
            simple_params(),
        );
        assert!(matches!(r, Err(Error::InvalidServerName(_))), "{name:?}");
    }
}

#[test]
fn key_update_from_server_is_honoured() {
    let (sh, flight) = simple_records();
    let s_ap = simple_secret("s ap traffic");
    let c_ap = simple_secret("c ap traffic");
    let suite = CipherSuite::Aes128GcmSha256;
    let mut server = RecordCipher::new(suite, &s_ap);
    let ku = server
        .seal(22, &super::handshake::message(24, &[1]))
        .unwrap();
    let s_ap2 = super::keyschedule::next_traffic_secret(suite.hash(), &s_ap);
    let app = RecordCipher::new(suite, &s_ap2)
        .seal(23, b"after update")
        .unwrap();
    let mut conn = handshake_with([sh, flight, ku, app].concat()).unwrap();
    let after_handshake = conn.get_ref().output.len();
    let mut buf = [0u8; 64];
    let n = conn.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"after update");
    // The client answered with KeyUpdate(update_not_requested) under its old key...
    let out = conn.get_ref().output[after_handshake..].to_vec();
    let mut old = RecordCipher::new(suite, &c_ap);
    let (ct, pt) = old.open(&out[..5], &out[5..]).unwrap();
    assert_eq!((ct, pt), (22, vec![24, 0, 0, 1, 0]));
    // ...and now writes under the next key.
    conn.write_all(b"hi").unwrap();
    let out = conn.get_ref().output[after_handshake + out.len()..].to_vec();
    let c_ap2 = super::keyschedule::next_traffic_secret(suite.hash(), &c_ap);
    let (ct, pt) = RecordCipher::new(suite, &c_ap2)
        .open(&out[..5], &out[5..])
        .unwrap();
    assert_eq!((ct, pt), (23, b"hi".to_vec()));
}

#[test]
fn truncated_stream_mid_record_is_an_error() {
    let (sh, flight) = simple_records();
    let mut conn = handshake_with([sh, flight, vec![23, 3, 3, 0, 40, 1, 2]].concat()).unwrap();
    let e = conn.read(&mut [0u8; 8]).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn eof_at_record_boundary_reads_as_eof() {
    let (sh, flight) = simple_records();
    let mut conn = handshake_with([sh, flight].concat()).unwrap();
    assert_eq!(conn.read(&mut [0u8; 8]).unwrap(), 0);
}

// ---- X.509 and path validation against real chains -------------------------------------------

const ROOTS: &[u8] = include_bytes!("testdata/roots.pem");

fn chain(name: &str) -> Vec<Certificate> {
    let pem: &[u8] = match name {
        "chatgpt.com" => include_bytes!("testdata/chatgpt.com.pem"),
        "auth.openai.com" => include_bytes!("testdata/auth.openai.com.pem"),
        "www.google.com" => include_bytes!("testdata/www.google.com.pem"),
        _ => unreachable!(),
    };
    super::pem::parse_certificates_pem(pem)
        .iter()
        .map(|d| Certificate::from_der(d).expect("parse"))
        .collect()
}

fn roots() -> RootStore {
    let mut r = RootStore::new();
    assert_eq!(r.add_pem(ROOTS), 5);
    r
}

/// 2026-12-15T00:00:00Z, inside every embedded certificate's validity window.
fn test_now() -> i64 {
    days_from_civil(2026, 12, 15) * 86400
}

#[test]
fn parses_real_certificates() {
    let c = chain("chatgpt.com");
    assert_eq!(c.len(), 3);
    assert!(c[0].dns_names.iter().any(|n| n == "chatgpt.com"));
    assert_eq!(c[0].subject_common_name.as_deref(), Some("chatgpt.com"));
    assert!(matches!(c[0].public_key, super::x509::PublicKey::Ec { .. }));
    assert!(!c[0].is_ca());
    assert!(c[1].is_ca());
    assert_eq!(c[0].ext_key_usage, Some((true, false)));

    let a = chain("auth.openai.com");
    assert_eq!(a[0].dns_names, vec!["*.auth.openai.com", "auth.openai.com"]);
    assert_eq!(a[0].key_usage, Some(super::x509::KU_DIGITAL_SIGNATURE));

    let g = chain("www.google.com");
    assert_eq!(g[0].dns_names, vec!["www.google.com"]);
    assert!(g[1].public_key.rsa_bits() >= 2048);
    for r in super::pem::parse_certificates_pem(ROOTS) {
        let root = Certificate::from_der(&r).unwrap();
        assert!(root.is_ca());
        // Self-signed roots verify under their own key (root self-signatures are never relied
        // on, and the legacy GlobalSign root is SHA-1 signed, which we refuse).
        assert_eq!(root.raw_subject, root.raw_issuer);
        let sha1 = matches!(
            root.signature_algorithm,
            super::x509::SignatureAlgorithm::Known {
                hash: crate::crypto::HashAlg::Sha1,
                ..
            }
        );
        assert_eq!(root.check_signature_from(&root).is_ok(), !sha1);
    }
}

#[test]
fn validates_real_chains() {
    let roots = roots();
    for host in ["chatgpt.com", "auth.openai.com", "www.google.com"] {
        let c = chain(host);
        let path =
            verify_chain(&c, &roots, host, test_now()).unwrap_or_else(|e| panic!("{host}: {e}"));
        assert!(path.len() >= 3, "{host}");
        assert!(roots.contains(path.last().unwrap()), "{host}");
    }
    // Wildcard SAN.
    verify_chain(
        &chain("auth.openai.com"),
        &roots,
        "x.auth.openai.com",
        test_now(),
    )
    .unwrap();
}

#[test]
fn rejects_wrong_host() {
    let roots = roots();
    for host in [
        "foo.chatgpt.com",
        "a.b.auth.openai.com",
        "google.com",
        "127.0.0.1",
    ] {
        let base = match host {
            "foo.chatgpt.com" => "chatgpt.com",
            "a.b.auth.openai.com" => "auth.openai.com",
            _ => "www.google.com",
        };
        match verify_chain(&chain(base), &roots, host, test_now()) {
            Err(VerifyError::Hostname(m)) => assert!(m.contains("not "), "{m}"),
            other => panic!("{host}: {other:?}"),
        }
    }
}

#[test]
fn rejects_expired_and_not_yet_valid() {
    let roots = roots();
    let c = chain("chatgpt.com");
    let after = c[0].not_after + 1;
    match verify_chain(&c, &roots, "chatgpt.com", after) {
        Err(VerifyError::Expired(m)) => assert!(m.contains("is after"), "{m}"),
        other => panic!("{other:?}"),
    }
    match verify_chain(&c, &roots, "chatgpt.com", c[0].not_before - 1) {
        Err(VerifyError::Expired(m)) => assert!(m.contains("is before"), "{m}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn rejects_unknown_authority_and_missing_intermediate() {
    let c = chain("www.google.com");
    assert!(matches!(
        verify_chain(&c, &RootStore::new(), "www.google.com", test_now()),
        Err(VerifyError::UnknownAuthority(_))
    ));
    assert!(matches!(
        verify_chain(&c[..1], &roots(), "www.google.com", test_now()),
        Err(VerifyError::UnknownAuthority(_))
    ));
}

#[test]
fn rejects_bad_signatures() {
    let roots = roots();
    for host in ["chatgpt.com", "www.google.com"] {
        // Tamper with the signature value (the last bytes of the DER).
        let mut der = chain(host)[0].der().to_vec();
        let n = der.len();
        der[n - 3] ^= 0x01;
        let mut c = chain(host);
        c[0] = Certificate::from_der(&der).unwrap();
        assert!(
            verify_chain(&c, &roots, host, test_now()).is_err(),
            "{host} sig"
        );

        // Tamper with the signed TBS (a byte of the SAN dNSName).
        let mut der = chain(host)[0].der().to_vec();
        let pos = der
            .windows(host.len())
            .rposition(|w| w == host.as_bytes())
            .unwrap();
        der[pos] ^= 0x20; // change letter case: still a valid name, wrong signature
        let mut c = chain(host);
        c[0] = Certificate::from_der(&der).unwrap();
        match verify_chain(&c, &roots, host, test_now()) {
            Err(VerifyError::Invalid(m)) => assert!(m.contains("verification error"), "{m}"),
            other => panic!("{host}: {other:?}"),
        }
    }
}

#[test]
fn leaf_cannot_act_as_ca() {
    // Present the google leaf as the "issuer" of the chatgpt leaf by forging names: the
    // signature check fails first, and a non-CA is never accepted as an issuer.
    let roots = roots();
    let mut c = chain("chatgpt.com");
    c.truncate(1);
    c.push(chain("www.google.com")[0].clone());
    assert!(verify_chain(&c, &roots, "chatgpt.com", test_now()).is_err());
}

#[test]
fn rejects_garbage_certificates() {
    assert!(Certificate::from_der(&[]).is_err());
    assert!(Certificate::from_der(&[0x30, 0x03, 0x02, 0x01, 0x01]).is_err());
    let mut der = chain("chatgpt.com")[0].der().to_vec();
    der.push(0);
    assert!(Certificate::from_der(&der).is_err());
}

#[test]
fn verify_server_maps_errors_to_alerts() {
    let c: Vec<Vec<u8>> = chain("chatgpt.com")
        .iter()
        .map(|c| c.der().to_vec())
        .collect();
    let v = Verification::Roots(std::sync::Arc::new(RootStore::new()));
    let (alert, msg) = super::trust::verify_server(&c, "chatgpt.com", &v).unwrap_err();
    assert_eq!(alert, Alert::UNKNOWN_CA);
    assert_eq!(msg, "x509: certificate signed by unknown authority");
    let (alert, _) = super::trust::verify_server(&[vec![1, 2, 3]], "chatgpt.com", &v).unwrap_err();
    assert_eq!(alert, Alert::BAD_CERTIFICATE);
}

// ---- live (network) tests ------------------------------------------------------------------

fn live_get(host: &str) {
    let tcp = std::net::TcpStream::connect((host, 443)).expect("tcp connect");
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    tcp.set_write_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    let config = Config::with_alpn(["http/1.1"]);
    let mut s = super::connect(tcp, host, &config).unwrap_or_else(|e| panic!("{host}: {e}"));
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: clodex-tls-test\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0, "{host}: EOF before response headers");
        head.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&head);
    assert!(
        text.starts_with("HTTP/1.1 "),
        "{host}: {}",
        text.lines().next().unwrap_or("")
    );
    eprintln!(
        "{host}: {} via {} alpn={:?} certs={}",
        text.lines().next().unwrap(),
        s.cipher_suite().name(),
        s.negotiated_alpn().map(String::from_utf8_lossy),
        s.peer_certificates().len()
    );
    // Drain the rest (exercises close_notify / EOF handling).
    let _ = s.read_to_end(&mut Vec::new());
    let _ = s.shutdown();
}

#[test]
#[ignore = "network"]
fn live_chatgpt() {
    live_get("chatgpt.com");
}

#[test]
#[ignore = "network"]
fn live_auth_openai() {
    live_get("auth.openai.com");
}

#[test]
#[ignore = "network"]
fn live_google() {
    live_get("www.google.com");
}

#[test]
#[ignore = "network"]
fn live_wrong_host_is_rejected() {
    // Connect to www.google.com but verify as a name it does not cover.
    let tcp = std::net::TcpStream::connect(("www.google.com", 443)).unwrap();
    match super::connect(tcp, "example.com", &Config::default()) {
        Err(Error::Certificate(m)) => eprintln!("rejected as expected: {m}"),
        other => panic!("expected certificate error, got {other:?}"),
    }
}

#[test]
#[ignore = "network"]
fn live_http_client_https_get() {
    let client = crate::http::Client::new(crate::http::Transport::shared());
    let mut resp = client.get("https://www.google.com/").expect("https GET");
    assert!((200..500).contains(&resp.status), "{}", resp.status);
    let mut body = Vec::new();
    resp.body.read_to_end(&mut body).unwrap();
    assert!(!body.is_empty());
    eprintln!(
        "http::Client GET https://www.google.com/ -> {} ({} bytes)",
        resp.status_line,
        body.len()
    );
}

#[test]
fn retry_cookie_must_fit_the_second_hello() {
    let mut exts = vec![0, 43, 0, 2, 3, 4, 0, 44];
    let len = 65470u16;
    exts.extend_from_slice(&(len + 2).to_be_bytes());
    exts.extend_from_slice(&len.to_be_bytes());
    exts.resize(exts.len() + usize::from(len), 7);
    let record = server_hello_record(&[], super::handshake::HRR_RANDOM, 0x1301, &exts);
    let input = record[5..]
        .chunks(16384)
        .flat_map(|part| super::record::plaintext_record(22, 0x0303, part))
        .collect();
    let (alert, reason) = protocol_alert(handshake_with(input));
    assert_eq!(alert, Alert::ILLEGAL_PARAMETER);
    assert!(reason.contains("retry extensions"));
}

#[test]
fn invalid_alpn_lengths_fail_before_encoding() {
    for protocols in [vec![vec![]], vec![vec![1; 256]], vec![vec![1; 255]; 256]] {
        let config = Config::with_alpn(protocols);
        let result = client_handshake(Mock::new(vec![]), "example.com", &config, simple_params());
        assert_eq!(protocol_alert(result).0, Alert::INTERNAL_ERROR);
    }
}

#[test]
fn server_certificates_must_allow_signing() {
    let mut c = chain("chatgpt.com");
    c[0].key_usage = Some(1 << 2);
    assert!(
        matches!(verify_chain(&c,&roots(),"chatgpt.com",test_now()), Err(VerifyError::Invalid(e)) if e.contains("digitalSignature"))
    );
    assert!(super::der::bit_string_flags(&[7, 0x84]).is_err());
    assert!(super::der::bit_string_flags(&[7, 0x80]).is_ok());
    assert!(super::trust::verify_server(&[], "example.com", &Verification::System).is_err());
}

#[test]
fn issuer_constraints_cover_wildcards_mapped_ips_and_intermediates() {
    use super::x509::NameConstraints;
    let mut c = chain("chatgpt.com");
    let roots = roots();
    let mut nc = NameConstraints {
        excluded_dns: vec!["private.example.org".into()],
        ..Default::default()
    };
    c[1].name_constraints = Some(nc.clone());
    c[0].dns_names = vec!["*.example.org".into()];
    let rejected = |path: &[Certificate], host| matches!(verify_chain(path,&roots,host,test_now()),Err(VerifyError::Invalid(e)) if e.contains("name constraints"));
    assert!(rejected(&c, "private.example.org"));
    assert!(verify_chain(&c, &roots, "public.example.org", test_now()).is_ok());
    nc.excluded_ip.push((vec![10, 0, 0, 0], vec![255, 0, 0, 0]));
    c[1].name_constraints = Some(nc.clone());
    c[0].ip_addresses = vec!["::ffff:10.1.2.3".parse().unwrap()];
    assert!(rejected(&c, "10.1.2.3"));
    c[0].ip_addresses.clear();
    c[1].dns_names = vec!["private.example.org".into()];
    let mut anchor = verify_chain(&c, &roots, "public.example.org", test_now())
        .unwrap()
        .pop()
        .unwrap();
    anchor.name_constraints = Some(nc);
    let mut constrained = RootStore::new();
    constrained.add(anchor);
    assert!(
        matches!(verify_chain(&c,&constrained,"public.example.org",test_now()),Err(VerifyError::Invalid(e)) if e.contains("name constraints"))
    );
}

#[test]
fn large_extension_block_rejects_late_duplicate() {
    let mut block = Vec::new();
    for id in 0..16000u16 {
        block.extend_from_slice(&id.to_be_bytes());
        block.extend_from_slice(&[0, 0]);
    }
    assert_eq!(
        super::handshake::parse_extensions(&block).unwrap().len(),
        16000
    );
    block.extend_from_within(0..4);
    assert!(super::handshake::parse_extensions(&block).is_none());
}

#[test]
fn retry_must_end_its_record() {
    let ext = [0, 43, 0, 2, 3, 4, 0, 44, 0, 3, 0, 1, 42];
    let mut rec = server_hello_record(&[], super::handshake::HRR_RANDOM, 0x1301, &ext);
    rec[4] += 1;
    rec.push(2);
    assert_eq!(
        protocol_alert(handshake_with(rec)).0,
        Alert::UNEXPECTED_MESSAGE
    );
}

#[test]
fn reject_unsolicited_certificate_extensions_and_invalid_requests() {
    let (sh, flight) = simple_records();
    for request in [
        vec![0, 0, 0],
        vec![1, 5, 0, 8, 0, 13, 0, 4, 0, 2, 4, 3],
        vec![0, 0, 7, 0, 13, 0, 3, 0, 1, 4],
    ] {
        let changed = rewrite_flight(&flight, |pt| {
            pt.splice(40..40, super::handshake::message(13, &request));
        });
        assert_eq!(
            protocol_alert(handshake_with([sh.clone(), changed].concat())).0,
            Alert::DECODE_ERROR
        );
    }
    let changed = rewrite_flight(&flight, |pt| {
        // RFC 8448's 445-byte Certificate has one entry with no extensions.
        pt[43] += 4;
        pt[47] += 4;
        pt[484] = 4;
        pt.splice(485..485, [0, 16, 0, 0]);
    });
    assert_eq!(
        protocol_alert(handshake_with([sh, changed].concat())).0,
        Alert::DECODE_ERROR
    );
}

#[test]
fn fuzz_der_and_certificates() {
    for cert in chain("chatgpt.com") {
        super::exercise_decoder(cert.der(), 512, |input| {
            let mut reader = super::der::Der::new(input);
            while reader.read().is_ok() {}
            let _ = Certificate::from_der(input);
            let _ = super::x509::parse_spki(input);
            let _ = super::pem::parse_pem(input);
        });
    }
}

#[test]
fn fuzz_records_and_handshake_messages() {
    let (sh, flight) = simple_records();
    super::exercise_decoder(&sh[9..], 1024, |input| {
        let _ = super::handshake::parse_client_hello(input);
        let _ = super::handshake::parse_server_hello(input);
        let _ = super::handshake::parse_extensions(input);
    });
    let params = simple_params();
    super::exercise_decoder(&[sh, flight.clone()].concat(), 64, |input| {
        let _ = client_handshake(
            Mock::new(input.to_vec()),
            "server",
            &insecure_config(),
            HelloParams {
                random: params.random,
                session_id: Vec::new(),
                x25519_secret: params.x25519_secret,
                p256_secret: params.p256_secret,
                client_hello_overrides: params.client_hello_overrides.clone(),
            },
        );
    });
    let secret = simple_secret("s hs traffic");
    super::exercise_decoder(&flight, 256, |input| {
        if let Some((header, body)) = input.split_at_checked(5) {
            let _ = RecordCipher::new(CipherSuite::Aes128GcmSha256, &secret).open(header, body);
        }
    });
}

#[test]
fn rooted_ipv4_requires_ip_san_and_omits_sni() {
    let mut cert = chain("chatgpt.com").remove(0);
    cert.dns_names = vec!["127.0.0.1".into()];
    assert!(super::x509::verify_hostname(&cert, "127.0.0.1.").is_err());
    cert.ip_addresses.push("127.0.0.1".parse().unwrap());
    assert!(super::x509::verify_hostname(&cert, "127.0.0.1.").is_ok());
    let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut mock = Mock::new(vec![]);
    mock.log = Some(log.clone());
    let mut params = simple_params();
    params.client_hello_overrides.clear();
    let _ = client_handshake(mock, "127.0.0.1.", &Config::default(), params);
    let hello = super::handshake::parse_client_hello(&log.borrow()[5..]).unwrap();
    assert!(
        !hello
            .extensions
            .contains(&super::handshake::EXT_SERVER_NAME)
    );
}

#[test]
fn bound_consecutive_ignored_records() {
    let ccs = [20, 3, 3, 0, 1, 1];
    let (sh, flight) = simple_records();
    assert_eq!(
        protocol_alert(handshake_with([sh.clone(), ccs.repeat(33)].concat())),
        (
            Alert::UNEXPECTED_MESSAGE,
            "too many consecutive non-progress records".into()
        )
    );
    let mut input = [sh, flight].concat();
    let mut tx = RecordCipher::new(CipherSuite::Aes128GcmSha256, &simple_secret("s ap traffic"));
    for _ in 0..2 {
        for _ in 0..32 {
            input.extend(tx.seal(23, &[]).unwrap());
        }
        input.extend(tx.seal(23, b"x").unwrap());
    }
    for _ in 0..33 {
        input.extend(tx.seal(23, &[]).unwrap());
    }
    let mut stream = handshake_with(input).unwrap();
    let mut out = [0; 2];
    stream.read_exact(&mut out).unwrap();
    assert_eq!(&out, b"xx");
    assert!(stream.read(&mut out).is_err());
    assert!(stream.write_all(b"closed").is_err());
}

#[test]
fn reject_all_zero_secret_wycheproof_shares_at_tls_boundary() {
    let mut count = 0;
    for line in include_str!("../../testdata/crypto/x25519_test.txt").lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() != 5 || fields[4] != "0".repeat(64) {
            continue;
        }
        let mut ext = vec![0, 43, 0, 2, 3, 4, 0, 51, 0, 36, 0, 29, 0, 32];
        ext.extend(crate::encoding::hex_decode(fields[3]).unwrap());
        let rec = server_hello_record(&[], [3; 32], 0x1301, &ext);
        assert_eq!(
            protocol_alert(handshake_with(rec)).0,
            Alert::ILLEGAL_PARAMETER,
            "case {}",
            fields[1]
        );
        count += 1;
    }
    assert_eq!(count, 31);
}

/// Makes the first intermediate self-issued (a key rollover certificate) and applies `edit` to
/// the CA directly above it, returning the edited chain and a root store containing the path.
fn self_issued_below(edit: impl Fn(&mut Certificate)) -> (Vec<Certificate>, RootStore) {
    let mut c = chain("chatgpt.com");
    let path = verify_chain(&c, &roots(), "chatgpt.com", test_now()).unwrap();
    let issuer = c[1].raw_issuer.clone();
    c[1].raw_subject = issuer.clone();
    c[0].raw_issuer = issuer;
    let mut store = RootStore::new();
    let above = &path[2];
    match c.iter().position(|x| x == above) {
        Some(k) => {
            edit(&mut c[k]);
            store.add(path.last().unwrap().clone());
        }
        None => {
            let mut anchor = above.clone();
            edit(&mut anchor);
            store.add(anchor);
        }
    }
    (c, store)
}

#[test]
fn path_length_counts_self_issued_intermediates() {
    let (c, store) = self_issued_below(|_| {});
    assert!(verify_chain(&c, &store, "chatgpt.com", test_now()).is_ok());
    let (c, store) = self_issued_below(|ca| ca.basic_constraints = Some((true, Some(0))));
    assert!(verify_chain(&c, &store, "chatgpt.com", test_now()).is_err());
}

#[test]
fn name_constraints_cover_self_issued_intermediates() {
    let (mut c, store) = self_issued_below(|ca| {
        ca.name_constraints = Some(super::x509::NameConstraints {
            excluded_dns: vec!["private.example.org".into()],
            ..Default::default()
        })
    });
    assert!(verify_chain(&c, &store, "chatgpt.com", test_now()).is_ok());
    c[1].dns_names = vec!["private.example.org".into()];
    assert!(verify_chain(&c, &store, "chatgpt.com", test_now()).is_err());
}

#[test]
fn mismatched_key_identifiers_are_tried_last() {
    let mut c = chain("chatgpt.com");
    c[1].subject_key_id = Some(vec![0xff; 20]);
    verify_chain(&c, &roots(), "chatgpt.com", test_now()).unwrap();
}

#[test]
fn chains_through_distrusted_keys_are_rejected() {
    let c = chain("chatgpt.com");
    let hash =
        crate::encoding::hex_encode(crate::crypto::sha256(c[1].raw_subject_public_key_info()));
    let other = "00".repeat(32);
    let verify = |list: &[&str]| {
        super::verify::verify_chain_with(&c, &roots(), "chatgpt.com", test_now(), list)
    };
    assert!(verify(&[other.as_str()]).is_ok());
    assert!(
        matches!(verify(&[hash.as_str()]), Err(VerifyError::Invalid(e)) if e == "x509: no valid chains built")
    );
}

#[test]
fn leaf_validity_is_checked_before_the_hostname() {
    let c = chain("chatgpt.com");
    let after = c[0].not_after + 1;
    assert!(matches!(
        verify_chain(&c, &roots(), "wrong.example", after),
        Err(VerifyError::Expired(_))
    ));
}

#[test]
fn record_versions_and_compatibility_ccs_follow_go() {
    let ccs = [20, 3, 3, 0, 1, 1];
    let (sh, flight) = simple_records();
    assert!(handshake_with([sh.clone(), ccs.to_vec(), flight.clone()].concat()).is_ok());
    // Go rejects a CCS before the ServerHello and a malformed CCS payload.
    assert_eq!(
        protocol_alert(handshake_with(
            [ccs.to_vec(), sh.clone(), flight.clone()].concat()
        ))
        .0,
        Alert::UNEXPECTED_MESSAGE
    );
    let bad_ccs = [20, 3, 3, 0, 1, 2];
    assert_eq!(
        protocol_alert(handshake_with(
            [sh.clone(), bad_ccs.to_vec(), flight.clone()].concat()
        ))
        .0,
        Alert::DECODE_ERROR
    );
    // After the ServerHello every record must carry version 0x0303.
    let mut old = flight.clone();
    old[2] = 1;
    assert_eq!(
        protocol_alert(handshake_with([sh.clone(), old].concat())),
        (
            Alert::PROTOCOL_VERSION,
            "received record with version 301 when expecting version 303".into()
        )
    );
    // A handshake message must not be split around a CCS.
    let secret = simple_secret("s hs traffic");
    let (_, plain) = RecordCipher::new(CipherSuite::Aes128GcmSha256, &secret)
        .open(&flight[..5], &flight[5..])
        .unwrap();
    let split = |middle: &[u8]| {
        let mut tx = RecordCipher::new(CipherSuite::Aes128GcmSha256, &secret);
        let first = tx.seal(22, &plain[..10]).unwrap();
        [
            sh.clone(),
            first,
            middle.to_vec(),
            tx.seal(22, &plain[10..]).unwrap(),
        ]
        .concat()
    };
    assert!(handshake_with(split(&[])).is_ok());
    assert_eq!(
        protocol_alert(handshake_with(split(&ccs))).0,
        Alert::UNEXPECTED_MESSAGE
    );
}
