//! The TLS 1.3 client state machine and the application data stream.

use super::codec::Reader;
use super::handshake::{self as hs, ClientHelloSpec, SentHello};
use super::keyschedule::{self as ks, CipherSuite};
use super::record::{
    self, CT_ALERT, CT_APPLICATION_DATA, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, HEADER_LEN,
    MAX_CIPHERTEXT, MAX_PLAINTEXT, OpenError, RecordCipher,
};
use super::x509::{self, PublicKey};
use super::{Alert, Config, Error};
use crate::crypto::{self, HashAlg};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::time::Duration;

/// Handshake messages larger than this are rejected (Certificate gets more room), as in Go.
const MAX_HANDSHAKE: usize = 65536;
const MAX_CERTIFICATE_MSG: usize = 262144;

/// Per-connection randomness. Tests substitute fixed values.
pub(crate) struct HelloParams {
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub x25519_secret: [u8; 32],
    pub p256_secret: [u8; 32],
    /// Send these exact ClientHello bytes (first, and after a HelloRetryRequest) instead of
    /// building them (RFC 8448 trace tests).
    #[cfg(test)]
    pub client_hello_overrides: Vec<Vec<u8>>,
}

impl HelloParams {
    pub fn random() -> Self {
        let mut p = HelloParams {
            random: [0; 32],
            // A non-empty legacy_session_id selects middlebox compatibility mode.
            session_id: crypto::random_bytes(32),
            x25519_secret: [0; 32],
            p256_secret: [0; 32],
            #[cfg(test)]
            client_hello_overrides: Vec::new(),
        };
        crypto::fill_random(&mut p.random);
        crypto::fill_random(&mut p.x25519_secret);
        crypto::fill_random(&mut p.p256_secret);
        p
    }

    fn public_share(&self, group: u16) -> Vec<u8> {
        match group {
            hs::GROUP_X25519 => crypto::x25519_base(&self.x25519_secret).to_vec(),
            _ => crypto::p256_public(&self.p256_secret).to_vec(),
        }
    }

    fn shared_secret(&self, group: u16, peer: &[u8]) -> Option<Vec<u8>> {
        match group {
            hs::GROUP_X25519 => {
                let peer: &[u8; 32] = peer.try_into().ok()?;
                let s = crypto::x25519(&self.x25519_secret, peer);
                // A low-order peer point yields all zeros (RFC 7748 section 6.1).
                if crypto::constant_time_eq(&s, &[0u8; 32]) {
                    None
                } else {
                    Some(s.to_vec())
                }
            }
            hs::GROUP_SECP256R1 => crypto::p256_ecdh(&self.p256_secret, peer).map(|s| s.to_vec()),
            _ => None,
        }
    }
}

/// One parsed record (after decryption).
enum Rec {
    Data(u8, Vec<u8>),
    /// The peer sent close_notify.
    CloseNotify,
    /// The transport reached EOF exactly at a record boundary.
    Eof,
}

/// A TLS 1.3 client connection over the byte stream `S`.
pub struct TlsStream<S: Read + Write> {
    io: S,
    rbuf: Vec<u8>,
    hs_buf: Vec<u8>,
    app: Vec<u8>,
    app_pos: usize,
    read_cipher: Option<RecordCipher>,
    write_cipher: Option<RecordCipher>,
    suite: CipherSuite,
    client_ap: Vec<u8>,
    server_ap: Vec<u8>,
    non_progress: usize,
    /// The server's Finished has been processed (CCS is no longer tolerated).
    server_finished: bool,
    received_any: bool,
    /// A ServerHello or HelloRetryRequest has been accepted.
    suite_negotiated: bool,
    read_closed: bool,
    write_closed: bool,
    failed: bool,
    max_send_fragment: usize,
    alpn: Option<Vec<u8>>,
    peer_certificates: Vec<Vec<u8>>,
    #[cfg(test)]
    pub(crate) secrets: Vec<(&'static str, Vec<u8>)>,
}

impl<S: Read + Write> std::fmt::Debug for TlsStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsStream")
            .field("cipher_suite", &self.suite.name())
            .field("alpn", &self.alpn.as_deref().map(String::from_utf8_lossy))
            .finish_non_exhaustive()
    }
}

/// Validates the server name and returns the SNI value to send (None for IP literals).
fn sni_for(server_name: &str) -> Result<Option<String>, Error> {
    let server_name = server_name.strip_suffix('.').unwrap_or(server_name);
    let bare = server_name
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(server_name);
    if bare.parse::<IpAddr>().is_ok() {
        return Ok(None);
    }
    let host = server_name;
    let valid = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    if !valid {
        return Err(Error::InvalidServerName(server_name.to_string()));
    }
    Ok(Some(host.to_ascii_lowercase()))
}

pub(crate) fn client_handshake<S: Read + Write>(
    io: S,
    server_name: &str,
    config: &Config,
    params: HelloParams,
) -> Result<TlsStream<S>, Error> {
    let sni = sni_for(server_name)?;
    let mut c = TlsStream {
        io,
        rbuf: Vec::new(),
        hs_buf: Vec::new(),
        app: Vec::new(),
        app_pos: 0,
        read_cipher: None,
        write_cipher: None,
        suite: CipherSuite::Aes128GcmSha256,
        client_ap: Vec::new(),
        server_ap: Vec::new(),
        non_progress: 0,
        server_finished: false,
        received_any: false,
        suite_negotiated: false,
        read_closed: false,
        write_closed: false,
        failed: false,
        max_send_fragment: MAX_PLAINTEXT,
        alpn: None,
        peer_certificates: Vec::new(),
        #[cfg(test)]
        secrets: Vec::new(),
    };
    match c.handshake(
        server_name,
        sni.as_deref().filter(|_| config.enable_sni),
        config,
        &params,
    ) {
        Ok(()) => Ok(c),
        Err(e) => {
            c.failed = true;
            Err(e)
        }
    }
}

impl<S: Read + Write> TlsStream<S> {
    /// The negotiated ALPN protocol, if any.
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// The negotiated cipher suite.
    pub fn cipher_suite(&self) -> CipherSuite {
        self.suite
    }

    /// The server's certificate chain as sent (DER, leaf first).
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        &self.peer_certificates
    }

    /// The underlying transport.
    pub fn get_ref(&self) -> &S {
        &self.io
    }

    /// The underlying transport (writing to it directly corrupts the TLS stream).
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }

    /// Sends close_notify. Further writes fail; reads still drain whatever the server sends.
    pub fn shutdown(&mut self) -> io::Result<()> {
        if self.write_closed || self.failed {
            return Ok(());
        }
        self.write_closed = true;
        self.write_records(CT_ALERT, &[1, 0])?;
        self.io.flush()
    }

    // ---- errors ---------------------------------------------------------------------------

    /// Sends a fatal alert (best effort), poisons the connection and returns the error.
    fn fatal(&mut self, alert: Alert, message: impl Into<String>) -> Error {
        self.send_alert_best_effort(alert);
        Error::Protocol {
            alert,
            message: message.into(),
        }
    }

    fn send_alert_best_effort(&mut self, alert: Alert) {
        if !self.failed && !self.write_closed {
            let _ = self.write_records(CT_ALERT, &[2, alert.0]);
            let _ = self.io.flush();
        }
        self.failed = true;
        self.write_closed = true;
    }

    // ---- record layer ---------------------------------------------------------------------

    fn write_records(&mut self, content_type: u8, data: &[u8]) -> Result<(), Error> {
        let mut out = Vec::with_capacity(data.len() + 64);
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[][..]]
        } else {
            data.chunks(self.max_send_fragment).collect()
        };
        for chunk in chunks {
            match self.write_cipher.as_mut() {
                Some(cipher) => match cipher.seal(content_type, chunk) {
                    Ok(rec) => out.extend_from_slice(&rec),
                    Err(_) => {
                        self.failed = true;
                        return Err(Error::Protocol {
                            alert: Alert::INTERNAL_ERROR,
                            message: "sequence number exhausted".into(),
                        });
                    }
                },
                None => {
                    // The initial ClientHello (not one sent after a HelloRetryRequest) uses
                    // legacy_record_version 0x0301 for compatibility.
                    let v = if content_type == CT_HANDSHAKE && !self.suite_negotiated {
                        0x0301
                    } else {
                        0x0303
                    };
                    out.extend_from_slice(&record::plaintext_record(content_type, v, chunk));
                }
            }
        }
        if let Err(e) = self.io.write_all(&out) {
            // A partially written record leaves the stream unusable for writing.
            self.write_closed = true;
            return Err(Error::Io(e));
        }
        Ok(())
    }

    // Socket timeouts alone do not stop a peer that continuously sends
    // ignored records or control messages without delivering application data.
    fn note_non_progress(&mut self) -> Result<(), Error> {
        self.non_progress += 1;
        if self.non_progress > 32 {
            return Err(self.fatal(
                Alert::UNEXPECTED_MESSAGE,
                "too many consecutive non-progress records",
            ));
        }
        Ok(())
    }

    /// Reads and unprotects the next record. Transport errors (including timeouts) leave the
    /// buffered state intact so the call can be retried.
    fn read_record(&mut self) -> Result<Rec, Error> {
        loop {
            if self.rbuf.len() >= HEADER_LEN {
                let ct = self.rbuf[0];
                let len = usize::from(u16::from_be_bytes([self.rbuf[3], self.rbuf[4]]));
                // After the (retry) ServerHello every record carries 0x0303 (Go haveVers).
                let version = u16::from_be_bytes([self.rbuf[1], self.rbuf[2]]);
                if self.suite_negotiated && version != hs::TLS12 {
                    return Err(self.fatal(
                        Alert::PROTOCOL_VERSION,
                        format!(
                            "received record with version {version:x} when expecting version {:x}",
                            hs::TLS12
                        ),
                    ));
                }
                let valid_type = matches!(
                    ct,
                    CT_CHANGE_CIPHER_SPEC | CT_ALERT | CT_HANDSHAKE | CT_APPLICATION_DATA
                );
                if !valid_type || self.rbuf[1] != 0x03 {
                    if !self.received_any {
                        return Err(self.fatal(
                            Alert::UNEXPECTED_MESSAGE,
                            "first record does not look like a TLS handshake",
                        ));
                    }
                    return Err(self.fatal(
                        Alert::UNEXPECTED_MESSAGE,
                        "received record with invalid header",
                    ));
                }
                if len > MAX_CIPHERTEXT {
                    return Err(self.fatal(Alert::RECORD_OVERFLOW, "oversized record received"));
                }
                if self.rbuf.len() >= HEADER_LEN + len {
                    let raw: Vec<u8> = self.rbuf.drain(..HEADER_LEN + len).collect();
                    self.received_any = true;
                    if let Some(rec) = self.process_record(&raw)? {
                        return Ok(rec);
                    }
                    self.note_non_progress()?;
                    continue;
                }
            }
            let mut tmp = [0u8; 16 * 1024 + 512];
            match self.io.read(&mut tmp) {
                Ok(0) => {
                    if self.rbuf.is_empty() {
                        return Ok(Rec::Eof);
                    }
                    self.failed = true;
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "tls: unexpected EOF in the middle of a record",
                    )));
                }
                Ok(n) => self.rbuf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(Error::Io(e)),
            }
        }
    }

    /// Returns None for records that are silently dropped (compatibility CCS, user_canceled).
    fn process_record(&mut self, raw: &[u8]) -> Result<Option<Rec>, Error> {
        let (header, body) = raw.split_at(HEADER_LEN);
        let outer = header[0];
        if outer == CT_CHANGE_CIPHER_SPEC {
            if body != [1] {
                return Err(self.fatal(Alert::DECODE_ERROR, "malformed change_cipher_spec record"));
            }
            // Like Go: never before the ServerHello, never inside a fragmented handshake
            // message. Unlike Go (which ignores it), RFC 8446 forbids it after Finished.
            if self.suite_negotiated && !self.server_finished && self.hs_buf.is_empty() {
                return Ok(None);
            }
            return Err(self.fatal(
                Alert::UNEXPECTED_MESSAGE,
                "unexpected change_cipher_spec record",
            ));
        }
        let (ct, data) = match self.read_cipher.as_mut() {
            Some(cipher) => {
                if outer != CT_APPLICATION_DATA {
                    return Err(self.fatal(
                        Alert::UNEXPECTED_MESSAGE,
                        "received unprotected record after key change",
                    ));
                }
                match cipher.open(header, body) {
                    Ok(v) => v,
                    Err(OpenError::BadMac) => {
                        return Err(self.fatal(Alert::BAD_RECORD_MAC, "invalid record MAC"));
                    }
                    Err(OpenError::Overflow) => {
                        return Err(self.fatal(Alert::RECORD_OVERFLOW, "oversized record received"));
                    }
                    Err(OpenError::NoContentType) => {
                        return Err(
                            self.fatal(Alert::UNEXPECTED_MESSAGE, "record has no content type")
                        );
                    }
                    Err(OpenError::SequenceExhausted) => {
                        return Err(self.fatal(Alert::INTERNAL_ERROR, "sequence number exhausted"));
                    }
                }
            }
            None => {
                if outer == CT_APPLICATION_DATA {
                    return Err(self.fatal(
                        Alert::UNEXPECTED_MESSAGE,
                        "received application data before handshake keys",
                    ));
                }
                if body.len() > MAX_PLAINTEXT {
                    return Err(self.fatal(Alert::RECORD_OVERFLOW, "oversized record received"));
                }
                (outer, body.to_vec())
            }
        };
        if !self.hs_buf.is_empty() && ct != CT_HANDSHAKE {
            return Err(self.fatal(
                Alert::UNEXPECTED_MESSAGE,
                "handshake message interleaved with other records",
            ));
        }
        match ct {
            CT_ALERT => {
                if data.len() != 2 {
                    return Err(self.fatal(Alert::DECODE_ERROR, "malformed alert record"));
                }
                let alert = Alert(data[1]);
                if alert == Alert::CLOSE_NOTIFY {
                    self.read_closed = true;
                    return Ok(Some(Rec::CloseNotify));
                }
                if alert == Alert::USER_CANCELED {
                    return Ok(None);
                }
                self.failed = true;
                self.write_closed = true;
                if !self.received_server_hello_marker() {
                    return Err(Error::HelloRejected(alert));
                }
                Err(Error::AlertReceived(alert))
            }
            CT_HANDSHAKE | CT_APPLICATION_DATA => {
                if ct == CT_HANDSHAKE && data.is_empty() {
                    return Err(
                        self.fatal(Alert::UNEXPECTED_MESSAGE, "zero-length handshake record")
                    );
                }
                Ok(Some(Rec::Data(ct, data)))
            }
            _ => Err(self.fatal(Alert::UNEXPECTED_MESSAGE, "unexpected inner content type")),
        }
    }

    /// True once anything beyond the server's reaction to ClientHello has been processed.
    fn received_server_hello_marker(&self) -> bool {
        self.read_cipher.is_some() || self.suite_negotiated
    }

    /// Takes one complete handshake message from `hs_buf`, if present.
    fn take_handshake_msg(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if self.hs_buf.len() < 4 {
            return Ok(None);
        }
        let len = (usize::from(self.hs_buf[1]) << 16)
            | (usize::from(self.hs_buf[2]) << 8)
            | usize::from(self.hs_buf[3]);
        let limit = if self.hs_buf[0] == hs::HT_CERTIFICATE {
            MAX_CERTIFICATE_MSG
        } else {
            MAX_HANDSHAKE
        };
        if len > limit {
            return Err(self.fatal(
                Alert::UNEXPECTED_MESSAGE,
                format!("handshake message of length {len} bytes exceeds maximum of {limit} bytes"),
            ));
        }
        if self.hs_buf.len() < 4 + len {
            return Ok(None);
        }
        Ok(Some(self.hs_buf.drain(..4 + len).collect()))
    }

    /// Reads the next handshake message during the handshake.
    fn read_handshake_msg(&mut self) -> Result<Vec<u8>, Error> {
        loop {
            if let Some(m) = self.take_handshake_msg()? {
                return Ok(m);
            }
            match self.read_record()? {
                Rec::Data(CT_HANDSHAKE, d) => {
                    self.non_progress = 0;
                    self.hs_buf.extend_from_slice(&d)
                }
                Rec::Data(_, _) => {
                    return Err(self.fatal(
                        Alert::UNEXPECTED_MESSAGE,
                        "received application data during the handshake",
                    ));
                }
                Rec::CloseNotify | Rec::Eof => {
                    self.failed = true;
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "tls: connection closed by peer during the handshake",
                    )));
                }
            }
        }
    }

    /// Reads a handshake message that must be of type `want`.
    fn expect_msg(&mut self, want: u8, what: &str) -> Result<Vec<u8>, Error> {
        let m = self.read_handshake_msg()?;
        if m[0] != want {
            return Err(self.fatal(
                Alert::UNEXPECTED_MESSAGE,
                format!(
                    "unexpected handshake message type {} (expected {what})",
                    m[0]
                ),
            ));
        }
        Ok(m)
    }

    /// Key changes and retry flights must end on a record boundary.
    fn check_key_change_boundary(&mut self) -> Result<(), Error> {
        if self.hs_buf.is_empty() {
            Ok(())
        } else {
            Err(self.fatal(
                Alert::UNEXPECTED_MESSAGE,
                "handshake data not aligned with key change",
            ))
        }
    }

    // ---- handshake ------------------------------------------------------------------------

    fn handshake(
        &mut self,
        server_name: &str,
        sni: Option<&str>,
        config: &Config,
        params: &HelloParams,
    ) -> Result<(), Error> {
        let build = |shares: &[(u16, Vec<u8>)], cookie: Option<&[u8]>| {
            hs::client_hello(&ClientHelloSpec {
                random: &params.random,
                session_id: &params.session_id,
                sni,
                alpn: &config.alpn_protocols,
                key_shares: shares,
                cookie,
            })
        };
        let mut shares = vec![(hs::GROUP_X25519, params.public_share(hs::GROUP_X25519))];
        let ch = build(&shares, None)
            .ok_or_else(|| self.fatal(Alert::INTERNAL_ERROR, "invalid ClientHello extensions"))?;
        #[cfg(test)]
        let ch = params.client_hello_overrides.first().cloned().unwrap_or(ch);
        let sent = hs::parse_client_hello(&ch).ok_or_else(|| Error::Protocol {
            alert: Alert::INTERNAL_ERROR,
            message: "failed to encode ClientHello".into(),
        })?;
        let compat = !sent.session_id.is_empty();
        let mut ccs_sent = false;
        let mut transcript: Vec<u8> = ch.clone();
        self.write_records(CT_HANDSHAKE, &ch)?;
        self.io.flush()?;

        // ServerHello, possibly preceded by one HelloRetryRequest.
        let mut hrr_suite: Option<CipherSuite> = None;
        let (suite, group, server_share) = loop {
            let msg = self.expect_msg(hs::HT_SERVER_HELLO, "ServerHello")?;
            let sh = match hs::parse_server_hello(&msg[4..]) {
                Some(sh) => sh,
                None => return Err(self.fatal(Alert::DECODE_ERROR, "malformed ServerHello")),
            };
            let Some(sv) = sh.ext(hs::EXT_SUPPORTED_VERSIONS) else {
                self.send_alert_best_effort(Alert::PROTOCOL_VERSION);
                return Err(Error::Tls12Only);
            };
            if sv != [0x03, 0x04] {
                if sv.len() == 2 && u16::from_be_bytes([sv[0], sv[1]]) < hs::TLS13 {
                    self.send_alert_best_effort(Alert::PROTOCOL_VERSION);
                    return Err(Error::Tls12Only);
                }
                return Err(self.fatal(
                    Alert::ILLEGAL_PARAMETER,
                    "server selected an unsupported protocol version",
                ));
            }
            if sh.legacy_version != hs::TLS12 {
                return Err(self.fatal(
                    Alert::ILLEGAL_PARAMETER,
                    "invalid ServerHello legacy_version",
                ));
            }
            if sh.session_id != sent.session_id.as_slice() {
                return Err(self.fatal(
                    Alert::ILLEGAL_PARAMETER,
                    "server echoed the wrong legacy_session_id",
                ));
            }
            if sh.compression != 0 {
                return Err(self.fatal(
                    Alert::ILLEGAL_PARAMETER,
                    "server selected a compression method",
                ));
            }
            let suite = match CipherSuite::from_id(sh.cipher_suite) {
                Some(s) if sent.suites.contains(&sh.cipher_suite) => s,
                _ => {
                    return Err(self.fatal(
                        Alert::ILLEGAL_PARAMETER,
                        "server chose an unconfigured cipher suite",
                    ));
                }
            };
            if let Some(prev) = hrr_suite
                && prev != suite
            {
                return Err(self.fatal(
                    Alert::ILLEGAL_PARAMETER,
                    "server changed cipher suite after a HelloRetryRequest",
                ));
            }
            let hash = suite.hash();
            if sh.is_hrr() {
                self.check_key_change_boundary()?;
                if hrr_suite.is_some() {
                    return Err(self.fatal(
                        Alert::UNEXPECTED_MESSAGE,
                        "server sent two HelloRetryRequest messages",
                    ));
                }
                for (t, _) in &sh.extensions {
                    if !matches!(
                        *t,
                        hs::EXT_SUPPORTED_VERSIONS | hs::EXT_KEY_SHARE | hs::EXT_COOKIE
                    ) {
                        return Err(self.fatal(
                            Alert::UNSUPPORTED_EXTENSION,
                            "unexpected extension in HelloRetryRequest",
                        ));
                    }
                }
                let cookie = sh.ext(hs::EXT_COOKIE).map(|c| c.to_vec());
                let cookie = match cookie.as_deref() {
                    Some(c) => {
                        let mut r = Reader::new(c);
                        match r.vec16() {
                            Some(v) if !v.is_empty() && r.is_empty() => Some(v.to_vec()),
                            _ => {
                                return Err(self.fatal(
                                    Alert::DECODE_ERROR,
                                    "malformed HelloRetryRequest cookie",
                                ));
                            }
                        }
                    }
                    None => None,
                };
                let ks_body = sh.ext(hs::EXT_KEY_SHARE).map(|k| k.to_vec());
                if let Some(k) = ks_body {
                    if k.len() != 2 {
                        return Err(self
                            .fatal(Alert::DECODE_ERROR, "malformed HelloRetryRequest key_share"));
                    }
                    let g = u16::from_be_bytes([k[0], k[1]]);
                    if !hs::SUPPORTED_GROUPS.contains(&g) || shares.iter().any(|(sg, _)| *sg == g) {
                        return Err(self.fatal(
                            Alert::ILLEGAL_PARAMETER,
                            "server selected an unsupported group in HelloRetryRequest",
                        ));
                    }
                    shares = vec![(g, params.public_share(g))];
                } else if cookie.is_none() {
                    return Err(self.fatal(
                        Alert::ILLEGAL_PARAMETER,
                        "HelloRetryRequest would not change the ClientHello",
                    ));
                }
                // Transcript: message_hash(ClientHello1) || HelloRetryRequest.
                let ch1_hash = hash.hash(&transcript);
                transcript = hs::message_hash(&ch1_hash);
                transcript.extend_from_slice(&msg);
                hrr_suite = Some(suite);
                self.suite_negotiated = true;
                if compat && !ccs_sent {
                    self.write_records(CT_CHANGE_CIPHER_SPEC, &[1])?;
                    ccs_sent = true;
                }
                let ch2 = build(&shares, cookie.as_deref()).ok_or_else(|| {
                    self.fatal(Alert::ILLEGAL_PARAMETER, "retry extensions too large")
                })?;
                #[cfg(test)]
                let ch2 = params.client_hello_overrides.get(1).cloned().unwrap_or(ch2);
                transcript.extend_from_slice(&ch2);
                self.write_records(CT_HANDSHAKE, &ch2)?;
                self.io.flush()?;
                continue;
            }
            for (t, _) in &sh.extensions {
                if !matches!(*t, hs::EXT_SUPPORTED_VERSIONS | hs::EXT_KEY_SHARE) {
                    return Err(self.fatal(
                        Alert::UNSUPPORTED_EXTENSION,
                        "unexpected extension in ServerHello",
                    ));
                }
            }
            let Some(k) = sh.ext(hs::EXT_KEY_SHARE) else {
                return Err(self.fatal(Alert::MISSING_EXTENSION, "server did not send a key share"));
            };
            let mut r = Reader::new(k);
            let (Some(group), Some(key)) = (r.u16(), r.vec16()) else {
                return Err(self.fatal(Alert::DECODE_ERROR, "malformed ServerHello key_share"));
            };
            if !r.is_empty() {
                return Err(self.fatal(Alert::DECODE_ERROR, "malformed ServerHello key_share"));
            }
            if !shares.iter().any(|(g, _)| *g == group) {
                return Err(self.fatal(
                    Alert::ILLEGAL_PARAMETER,
                    "server selected an unsupported group",
                ));
            }
            let key = key.to_vec();
            transcript.extend_from_slice(&msg);
            break (suite, group, key);
        };
        self.suite = suite;
        self.suite_negotiated = true;
        let hash = suite.hash();

        let Some(shared) = params.shared_secret(group, &server_share) else {
            return Err(self.fatal(Alert::ILLEGAL_PARAMETER, "invalid server key share"));
        };
        let secrets = ks::handshake_secrets(hash, &shared, &hash.hash(&transcript));
        #[cfg(test)]
        {
            self.secrets
                .push(("handshake", secrets.handshake_secret.clone()));
            self.secrets
                .push(("c hs traffic", secrets.client_hs.clone()));
            self.secrets
                .push(("s hs traffic", secrets.server_hs.clone()));
            self.secrets.push(("master", secrets.master.clone()));
        }
        self.check_key_change_boundary()?;
        self.read_cipher = Some(RecordCipher::new(suite, &secrets.server_hs));
        // From here on our records (including alerts) use the client handshake key.
        if compat && !ccs_sent {
            self.write_records(CT_CHANGE_CIPHER_SPEC, &[1])?;
        }
        self.write_cipher = Some(RecordCipher::new(suite, &secrets.client_hs));

        // EncryptedExtensions
        let ee = self.expect_msg(hs::HT_ENCRYPTED_EXTENSIONS, "EncryptedExtensions")?;
        self.process_encrypted_extensions(&ee, &sent, config)?;
        transcript.extend_from_slice(&ee);

        // Optional CertificateRequest, then Certificate.
        let mut requested_certificate = false;
        let mut msg = self.read_handshake_msg()?;
        if msg[0] == hs::HT_CERTIFICATE_REQUEST {
            let mut r = Reader::new(&msg[4..]);
            let ok = match (r.vec8(), r.vec16()) {
                (Some([]), Some(exts)) if r.is_empty() => {
                    hs::parse_extensions(exts).is_some_and(|list| {
                        list.iter().any(|(t, body)| {
                            if *t != hs::EXT_SIGNATURE_ALGORITHMS {
                                return false;
                            }
                            let mut algs = Reader::new(body);
                            algs.vec16()
                                .is_some_and(|v| !v.is_empty() && v.len().is_multiple_of(2))
                                && algs.is_empty()
                        })
                    })
                }
                _ => false,
            };
            if !ok {
                return Err(self.fatal(Alert::DECODE_ERROR, "malformed CertificateRequest"));
            }
            requested_certificate = true;
            transcript.extend_from_slice(&msg);
            msg = self.read_handshake_msg()?;
        }
        if msg[0] != hs::HT_CERTIFICATE {
            return Err(self.fatal(
                Alert::UNEXPECTED_MESSAGE,
                "server did not send a Certificate",
            ));
        }
        let chain = match parse_certificate_msg(&msg[4..]) {
            Some(c) if !c.is_empty() => c,
            Some(_) => {
                return Err(self.fatal(Alert::DECODE_ERROR, "received empty certificates message"));
            }
            None => return Err(self.fatal(Alert::DECODE_ERROR, "malformed Certificate message")),
        };
        transcript.extend_from_slice(&msg);
        let leaf = match super::trust::verify_server(&chain, server_name, &config.verification) {
            Ok(leaf) => leaf,
            Err((alert, message)) => {
                self.send_alert_best_effort(alert);
                return Err(Error::Certificate(message));
            }
        };
        self.peer_certificates = chain;

        // CertificateVerify
        let cv = self.expect_msg(hs::HT_CERTIFICATE_VERIFY, "CertificateVerify")?;
        let mut r = Reader::new(&cv[4..]);
        let (Some(scheme), Some(sig)) = (r.u16(), r.vec16()) else {
            return Err(self.fatal(Alert::DECODE_ERROR, "malformed CertificateVerify"));
        };
        if !r.is_empty() {
            return Err(self.fatal(Alert::DECODE_ERROR, "malformed CertificateVerify"));
        }
        let Some((kind, sig_hash, curve)) = hs::cv_scheme(scheme) else {
            return Err(self.fatal(
                Alert::ILLEGAL_PARAMETER,
                format!("certificate used with invalid signature algorithm 0x{scheme:04x}"),
            ));
        };
        let key_ok = match (&leaf.public_key, curve) {
            (PublicKey::Ec { curve: c, .. }, Some(want)) => *c == want,
            // Go's minimum RSA size; publicly trusted certificates use 2048+.
            (PublicKey::Rsa { .. }, None) => leaf.public_key.rsa_bits() >= 1024,
            _ => false,
        };
        if !key_ok {
            return Err(self.fatal(
                Alert::ILLEGAL_PARAMETER,
                format!("signature algorithm 0x{scheme:04x} does not match the certificate key"),
            ));
        }
        let content = hs::server_cv_content(&hash.hash(&transcript));
        if !x509::verify_signature(kind, sig_hash, &leaf.public_key, &content, sig) {
            return Err(self.fatal(
                Alert::DECRYPT_ERROR,
                "invalid signature by the server certificate",
            ));
        }
        transcript.extend_from_slice(&cv);

        // Finished
        let fin = self.expect_msg(hs::HT_FINISHED, "Finished")?;
        let expected = ks::finished_verify_data(hash, &secrets.server_hs, &hash.hash(&transcript));
        if !crypto::constant_time_eq(&fin[4..], &expected) {
            return Err(self.fatal(Alert::DECRYPT_ERROR, "invalid server finished hash"));
        }
        transcript.extend_from_slice(&fin);
        self.server_finished = true;

        let (client_ap, server_ap) =
            ks::application_secrets(hash, &secrets.master, &hash.hash(&transcript));
        #[cfg(test)]
        {
            self.secrets.push(("c ap traffic", client_ap.clone()));
            self.secrets.push(("s ap traffic", server_ap.clone()));
        }
        self.check_key_change_boundary()?;
        self.read_cipher = Some(RecordCipher::new(suite, &server_ap));

        // Client flight.
        let mut flight = Vec::new();
        if requested_certificate {
            // No client certificate: an empty Certificate message.
            let mut body = Vec::new();
            super::codec::put_vec8(&mut body, &[]);
            super::codec::put_vec24(&mut body, &[]);
            let m = hs::message(hs::HT_CERTIFICATE, &body);
            transcript.extend_from_slice(&m);
            flight.extend_from_slice(&m);
        }
        let vd = ks::finished_verify_data(hash, &secrets.client_hs, &hash.hash(&transcript));
        flight.extend_from_slice(&hs::message(hs::HT_FINISHED, &vd));
        self.write_records(CT_HANDSHAKE, &flight)?;
        self.io.flush()?;
        self.write_cipher = Some(RecordCipher::new(suite, &client_ap));
        self.client_ap = client_ap;
        self.server_ap = server_ap;
        self.non_progress = 0;
        Ok(())
    }

    fn process_encrypted_extensions(
        &mut self,
        msg: &[u8],
        sent: &SentHello,
        config: &Config,
    ) -> Result<(), Error> {
        let mut r = Reader::new(&msg[4..]);
        let exts = match r
            .vec16()
            .filter(|_| r.is_empty())
            .and_then(hs::parse_extensions)
        {
            Some(e) => e,
            None => return Err(self.fatal(Alert::DECODE_ERROR, "malformed EncryptedExtensions")),
        };
        for (t, body) in exts {
            if !sent.extensions.contains(&t) {
                return Err(self.fatal(
                    Alert::UNSUPPORTED_EXTENSION,
                    format!("server sent unrequested extension {t}"),
                ));
            }
            match t {
                hs::EXT_SERVER_NAME => {
                    if !body.is_empty() {
                        return Err(
                            self.fatal(Alert::DECODE_ERROR, "malformed server_name extension")
                        );
                    }
                }
                hs::EXT_SUPPORTED_GROUPS | hs::EXT_MAX_FRAGMENT_LENGTH | hs::EXT_EARLY_DATA => {}
                hs::EXT_ALPN => {
                    let mut r = Reader::new(body);
                    let proto = r.vec16().filter(|_| r.is_empty()).and_then(|list| {
                        let mut l = Reader::new(list);
                        let p = l.vec8()?;
                        (l.is_empty() && !p.is_empty()).then_some(p)
                    });
                    let Some(proto) = proto else {
                        return Err(self.fatal(Alert::DECODE_ERROR, "malformed ALPN extension"));
                    };
                    if !config.alpn_protocols.iter().any(|p| p == proto) {
                        return Err(self.fatal(
                            Alert::ILLEGAL_PARAMETER,
                            "server selected unadvertised ALPN protocol",
                        ));
                    }
                    self.alpn = Some(proto.to_vec());
                }
                hs::EXT_RECORD_SIZE_LIMIT => {
                    let v = match body {
                        [a, b] => usize::from(u16::from_be_bytes([*a, *b])),
                        _ => {
                            return Err(
                                self.fatal(Alert::DECODE_ERROR, "malformed record_size_limit")
                            );
                        }
                    };
                    if v < 64 {
                        return Err(
                            self.fatal(Alert::ILLEGAL_PARAMETER, "record_size_limit too small")
                        );
                    }
                    // The limit counts the inner content type byte in TLS 1.3.
                    self.max_send_fragment = (v - 1).min(MAX_PLAINTEXT);
                }
                _ => {
                    return Err(self.fatal(
                        Alert::ILLEGAL_PARAMETER,
                        format!("extension {t} is not allowed in EncryptedExtensions"),
                    ));
                }
            }
        }
        Ok(())
    }

    // ---- post-handshake -------------------------------------------------------------------

    fn process_post_handshake(&mut self) -> Result<(), Error> {
        while let Some(msg) = self.take_handshake_msg()? {
            self.note_non_progress()?;
            let body = &msg[4..];
            match msg[0] {
                hs::HT_NEW_SESSION_TICKET => {
                    // Session resumption is not implemented; validate and discard.
                    let mut r = Reader::new(body);
                    let ok = r.u32().is_some()
                        && r.u32().is_some()
                        && r.vec8().is_some()
                        && r.vec16().is_some_and(|t| !t.is_empty())
                        && r.vec16().and_then(hs::parse_extensions).is_some()
                        && r.is_empty();
                    if !ok {
                        return Err(self.fatal(Alert::DECODE_ERROR, "malformed NewSessionTicket"));
                    }
                }
                hs::HT_KEY_UPDATE => {
                    let request = match body {
                        [0] => false,
                        [1] => true,
                        [_] => {
                            return Err(
                                self.fatal(Alert::ILLEGAL_PARAMETER, "invalid KeyUpdate request")
                            );
                        }
                        _ => return Err(self.fatal(Alert::DECODE_ERROR, "malformed KeyUpdate")),
                    };
                    self.check_key_change_boundary()?;
                    let hash = self.suite.hash();
                    self.server_ap = ks::next_traffic_secret(hash, &self.server_ap);
                    self.read_cipher = Some(RecordCipher::new(self.suite, &self.server_ap));
                    if request && !self.write_closed {
                        self.send_key_update(hash, false)?;
                    }
                }
                t => {
                    return Err(self.fatal(
                        Alert::UNEXPECTED_MESSAGE,
                        format!("unexpected post-handshake message type {t}"),
                    ));
                }
            }
        }
        Ok(())
    }

    fn send_key_update(&mut self, hash: HashAlg, request: bool) -> Result<(), Error> {
        let m = hs::message(hs::HT_KEY_UPDATE, &[u8::from(request)]);
        self.write_records(CT_HANDSHAKE, &m)?;
        self.io.flush()?;
        self.client_ap = ks::next_traffic_secret(hash, &self.client_ap);
        self.write_cipher = Some(RecordCipher::new(self.suite, &self.client_ap));
        Ok(())
    }

    /// Sends a KeyUpdate and switches to the next client traffic key; with `request` the
    /// server is asked to update its key too.
    pub fn update_keys(&mut self, request: bool) -> io::Result<()> {
        if self.failed || self.write_closed {
            return Err(Error::Closed.into());
        }
        let hash = self.suite.hash();
        Ok(self.send_key_update(hash, request)?)
    }

    fn read_app(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        loop {
            if self.app_pos < self.app.len() {
                let n = buf.len().min(self.app.len() - self.app_pos);
                buf[..n].copy_from_slice(&self.app[self.app_pos..self.app_pos + n]);
                self.app_pos += n;
                return Ok(n);
            }
            if self.read_closed {
                return Ok(0);
            }
            if self.failed {
                return Err(Error::Closed);
            }
            match self.read_record()? {
                Rec::Data(CT_APPLICATION_DATA, d) => {
                    if d.is_empty() {
                        self.note_non_progress()?;
                        continue;
                    }
                    self.non_progress = 0;
                    self.app = d;
                    self.app_pos = 0;
                }
                Rec::Data(_, d) => {
                    self.hs_buf.extend_from_slice(&d);
                    self.process_post_handshake()?;
                }
                Rec::CloseNotify => return Ok(0),
                // Like Go: a transport EOF at a record boundary without close_notify is EOF.
                Rec::Eof => {
                    self.read_closed = true;
                    return Ok(0);
                }
            }
        }
    }
}

/// We offer no CertificateEntry extensions (neither OCSP nor SCT).
fn parse_certificate_msg(body: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut r = Reader::new(body);
    let ctx = r.vec8()?;
    let list = r.vec24()?;
    if !ctx.is_empty() || !r.is_empty() {
        return None;
    }
    let mut l = Reader::new(list);
    let mut out = Vec::new();
    while !l.is_empty() {
        let cert = l.vec24()?;
        if !l.vec16()?.is_empty() || cert.is_empty() {
            return None;
        }
        out.push(cert.to_vec());
    }
    Some(out)
}

impl<S: Read + Write> Read for TlsStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        Ok(self.read_app(buf)?)
    }
}

impl<S: Read + Write> Write for TlsStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.failed || self.write_closed {
            return Err(Error::Closed.into());
        }
        if buf.is_empty() {
            return Ok(0);
        }
        self.write_records(CT_APPLICATION_DATA, buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.io.flush()
    }
}

impl TlsStream<std::net::TcpStream> {
    pub fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.io.set_read_timeout(d)
    }

    pub fn set_write_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.io.set_write_timeout(d)
    }

    /// Sends close_notify and shuts down the TCP write half.
    pub fn shutdown_tcp(&mut self) -> io::Result<()> {
        self.shutdown()?;
        self.io.shutdown(std::net::Shutdown::Write)
    }
}
