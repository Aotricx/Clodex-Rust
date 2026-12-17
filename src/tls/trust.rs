//! Server certificate verification: dispatches to the OS verifier (macOS, Windows) or to the
//! in-house path validator (other Unix and explicitly configured roots).

use super::verify::{self, VerifyError};
use super::x509::Certificate;
use super::{Alert, Verification};

/// Verifies the presented chain (DER, leaf first) for `host` and returns the parsed leaf.
/// On failure returns the alert to send and an error message.
pub(crate) fn verify_server(
    chain: &[Vec<u8>],
    host: &str,
    verification: &Verification,
) -> Result<Certificate, (Alert, String)> {
    let mut parsed = Vec::with_capacity(chain.len());
    for der in chain {
        match Certificate::from_der(der) {
            Ok(c) => parsed.push(c),
            Err(e) => {
                return Err((
                    Alert::BAD_CERTIFICATE,
                    format!("failed to parse certificate from server: {e}"),
                ));
            }
        }
    }
    if parsed.is_empty() {
        return Err((
            Alert::BAD_CERTIFICATE,
            "tls: server sent no certificates".into(),
        ));
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    match verification {
        Verification::Roots(roots) => in_house(&parsed, roots, host)?,
        Verification::System => system(chain, &parsed, host)?,
        #[cfg(test)]
        Verification::InsecureForTests => {}
    }
    Ok(parsed.swap_remove(0))
}

fn in_house(
    parsed: &[Certificate],
    roots: &verify::RootStore,
    host: &str,
) -> Result<(), (Alert, String)> {
    verify::verify_chain(parsed, roots, host, verify::unix_now())
        .map(|_| ())
        .map_err(|e| (alert_for(&e), e.to_string()))
}

pub(crate) fn alert_for(e: &VerifyError) -> Alert {
    match e {
        VerifyError::Hostname(_) | VerifyError::Invalid(_) => Alert::BAD_CERTIFICATE,
        VerifyError::Expired(_) => Alert::CERTIFICATE_EXPIRED,
        VerifyError::UnknownAuthority(_) => Alert::UNKNOWN_CA,
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn system(_chain: &[Vec<u8>], parsed: &[Certificate], host: &str) -> Result<(), (Alert, String)> {
    in_house(parsed, super::roots::system_roots(), host)
}

#[cfg(any(target_os = "macos", windows))]
fn system(chain: &[Vec<u8>], parsed: &[Certificate], host: &str) -> Result<(), (Alert, String)> {
    // Apply the same SAN-only identity and TLS signing requirements with native trust.
    verify::check_leaf_usage(&parsed[0]).map_err(|e| (alert_for(&e), e.to_string()))?;
    super::x509::verify_hostname(&parsed[0], host).map_err(|e| (Alert::BAD_CERTIFICATE, e.0))?;
    #[cfg(target_os = "macos")]
    let os = macos::verify(chain, host);
    #[cfg(windows)]
    let os = windows::verify(chain, host);
    match os {
        Ok(()) => Ok(()),
        Err(os_err) => {
            // SSL_CERT_FILE / SSL_CERT_DIR anchors supplement the OS store.
            let extra = super::roots::cached_env_roots();
            if !extra.is_empty() && in_house(parsed, extra, host).is_ok() {
                return Ok(());
            }
            Err(os_err)
        }
    }
}

#[cfg(not(any(unix, windows)))]
fn system(_chain: &[Vec<u8>], parsed: &[Certificate], host: &str) -> Result<(), (Alert, String)> {
    in_house(parsed, &super::roots::env_roots(), host)
}

#[cfg(target_os = "macos")]
mod macos {
    //! Security.framework trust evaluation (SecTrustEvaluateWithError, macOS 10.14+).

    use super::Alert;
    use std::ffi::{c_char, c_void};
    use std::ptr;

    type CFTypeRef = *const c_void;
    type CFIndex = isize;
    type OSStatus = i32;

    #[repr(C)]
    struct CFArrayCallBacks {
        _opaque: [u8; 0],
    }

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    const ERR_SEC_CERTIFICATE_EXPIRED: CFIndex = -67818;
    const ERR_SEC_HOST_NAME_MISMATCH: CFIndex = -67602;
    const ERR_SEC_NOT_TRUSTED: CFIndex = -67843;
    const ERR_SEC_CREATE_CHAIN_FAILED: CFIndex = -25318;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeArrayCallBacks: CFArrayCallBacks;
        fn CFDataCreate(alloc: CFTypeRef, bytes: *const u8, len: CFIndex) -> CFTypeRef;
        fn CFArrayCreate(
            alloc: CFTypeRef,
            values: *const CFTypeRef,
            num_values: CFIndex,
            callbacks: *const CFArrayCallBacks,
        ) -> CFTypeRef;
        fn CFStringCreateWithBytes(
            alloc: CFTypeRef,
            bytes: *const u8,
            num_bytes: CFIndex,
            encoding: u32,
            is_external: u8,
        ) -> CFTypeRef;
        fn CFStringGetLength(s: CFTypeRef) -> CFIndex;
        fn CFStringGetMaximumSizeForEncoding(len: CFIndex, encoding: u32) -> CFIndex;
        fn CFStringGetCString(s: CFTypeRef, buf: *mut c_char, size: CFIndex, encoding: u32) -> u8;
        fn CFErrorGetCode(err: CFTypeRef) -> CFIndex;
        fn CFErrorCopyDescription(err: CFTypeRef) -> CFTypeRef;
        fn CFRelease(cf: CFTypeRef);
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecCertificateCreateWithData(alloc: CFTypeRef, data: CFTypeRef) -> CFTypeRef;
        fn SecPolicyCreateSSL(server: u8, hostname: CFTypeRef) -> CFTypeRef;
        fn SecTrustCreateWithCertificates(
            certificates: CFTypeRef,
            policies: CFTypeRef,
            trust: *mut CFTypeRef,
        ) -> OSStatus;
        fn SecTrustEvaluateWithError(trust: CFTypeRef, error: *mut CFTypeRef) -> u8;
    }

    /// Owns one CoreFoundation reference.
    struct Cf(CFTypeRef);

    impl Drop for Cf {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: self.0 is a +1 reference obtained from a Create/Copy function.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    fn cf_string(s: &str) -> Option<Cf> {
        // SAFETY: bytes/len describe a valid UTF-8 buffer; the result is owned by Cf.
        let r = unsafe {
            CFStringCreateWithBytes(
                ptr::null(),
                s.as_ptr(),
                s.len() as CFIndex,
                K_CF_STRING_ENCODING_UTF8,
                0,
            )
        };
        (!r.is_null()).then_some(Cf(r))
    }

    fn string_from_cf(s: CFTypeRef) -> String {
        // SAFETY: s is a valid CFString; the buffer is sized by CFStringGetMaximumSizeForEncoding.
        unsafe {
            let len = CFStringGetLength(s);
            let cap = CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) + 1;
            let mut buf = vec![0u8; cap.max(1) as usize];
            if CFStringGetCString(s, buf.as_mut_ptr().cast(), cap, K_CF_STRING_ENCODING_UTF8) == 0 {
                return String::new();
            }
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            String::from_utf8_lossy(&buf[..end]).into_owned()
        }
    }

    pub(super) fn verify(chain: &[Vec<u8>], host: &str) -> Result<(), (Alert, String)> {
        let internal = |what: &str| {
            (
                Alert::INTERNAL_ERROR,
                format!("macOS trust evaluation failed: {what}"),
            )
        };
        let mut certs: Vec<Cf> = Vec::with_capacity(chain.len());
        for der in chain {
            // SAFETY: der is a valid buffer; CFDataCreate copies it.
            let data = Cf(unsafe { CFDataCreate(ptr::null(), der.as_ptr(), der.len() as CFIndex) });
            if data.0.is_null() {
                return Err(internal("CFDataCreate"));
            }
            // SAFETY: data is a valid CFData.
            let cert = Cf(unsafe { SecCertificateCreateWithData(ptr::null(), data.0) });
            if cert.0.is_null() {
                return Err((
                    Alert::BAD_CERTIFICATE,
                    "x509: macOS could not parse a certificate from the server".into(),
                ));
            }
            certs.push(cert);
        }
        let refs: Vec<CFTypeRef> = certs.iter().map(|c| c.0).collect();
        // SAFETY: refs holds valid CF objects; the array retains them.
        let array = Cf(unsafe {
            CFArrayCreate(
                ptr::null(),
                refs.as_ptr(),
                refs.len() as CFIndex,
                &raw const kCFTypeArrayCallBacks,
            )
        });
        if array.0.is_null() {
            return Err(internal("CFArrayCreate"));
        }
        let host_cf = cf_string(host).ok_or_else(|| internal("CFStringCreateWithBytes"))?;
        // SAFETY: host_cf is a valid CFString.
        let policy = Cf(unsafe { SecPolicyCreateSSL(1, host_cf.0) });
        if policy.0.is_null() {
            return Err(internal("SecPolicyCreateSSL"));
        }
        let mut trust_ref: CFTypeRef = ptr::null();
        // SAFETY: array and policy are valid; trust_ref receives a +1 reference.
        let status = unsafe { SecTrustCreateWithCertificates(array.0, policy.0, &mut trust_ref) };
        let trust = Cf(trust_ref);
        if status != 0 || trust.0.is_null() {
            return Err(internal(&format!(
                "SecTrustCreateWithCertificates returned {status}"
            )));
        }
        let mut err_ref: CFTypeRef = ptr::null();
        // SAFETY: trust is valid; err_ref receives a +1 CFError on failure.
        let ok = unsafe { SecTrustEvaluateWithError(trust.0, &mut err_ref) } != 0;
        let err = Cf(err_ref);
        if ok {
            return Ok(());
        }
        if err.0.is_null() {
            return Err((
                Alert::BAD_CERTIFICATE,
                "x509: certificate is not trusted".into(),
            ));
        }
        // SAFETY: err is a valid CFError.
        let code = unsafe { CFErrorGetCode(err.0) };
        // SAFETY: as above; the description is a +1 CFString.
        let desc = Cf(unsafe { CFErrorCopyDescription(err.0) });
        let text = if desc.0.is_null() {
            format!("SecTrust error {code}")
        } else {
            string_from_cf(desc.0)
        };
        let alert = match code {
            ERR_SEC_CERTIFICATE_EXPIRED => Alert::CERTIFICATE_EXPIRED,
            ERR_SEC_NOT_TRUSTED | ERR_SEC_CREATE_CHAIN_FAILED => Alert::UNKNOWN_CA,
            ERR_SEC_HOST_NAME_MISMATCH => Alert::BAD_CERTIFICATE,
            _ => Alert::BAD_CERTIFICATE,
        };
        Err((alert, format!("x509: {text}")))
    }
}

#[cfg(windows)]
mod windows {
    //! CryptoAPI chain building and SSL policy verification (crypt32).

    use super::Alert;
    use std::ffi::c_void;
    use std::ptr;

    const X509_ASN_ENCODING: u32 = 0x1;
    const PKCS_7_ASN_ENCODING: u32 = 0x10000;
    const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    const CERT_STORE_PROV_MEMORY: usize = 2;
    const CERT_STORE_ADD_ALWAYS: u32 = 4;
    const CERT_CHAIN_POLICY_SSL: usize = 4;
    const USAGE_MATCH_TYPE_OR: u32 = 1;
    const AUTHTYPE_SERVER: u32 = 2;
    const CERT_E_EXPIRED: u32 = 0x800B_0101;
    const CERT_E_UNTRUSTEDROOT: u32 = 0x800B_0109;
    const CERT_E_CHAINING: u32 = 0x800B_010A;
    const CERT_E_CN_NO_MATCH: u32 = 0x800B_010F;
    const SERVER_AUTH_OID: &[u8] = b"1.3.6.1.5.5.7.3.1\0";

    type HCertStore = *mut c_void;
    type PCertContext = *const c_void;
    type PChainContext = *const c_void;

    #[repr(C)]
    struct CtlUsage {
        c_usage_identifier: u32,
        rgpsz_usage_identifier: *const *const u8,
    }

    #[repr(C)]
    struct CertUsageMatch {
        dw_type: u32,
        usage: CtlUsage,
    }

    #[repr(C)]
    struct CertChainPara {
        cb_size: u32,
        requested_usage: CertUsageMatch,
    }

    #[repr(C)]
    struct SslExtraCertChainPolicyPara {
        cb_size: u32,
        dw_auth_type: u32,
        fdw_checks: u32,
        pwsz_server_name: *const u16,
    }

    #[repr(C)]
    struct CertChainPolicyPara {
        cb_size: u32,
        dw_flags: u32,
        pv_extra_policy_para: *mut c_void,
    }

    #[repr(C)]
    struct CertChainPolicyStatus {
        cb_size: u32,
        dw_error: u32,
        l_chain_index: i32,
        l_element_index: i32,
        pv_extra_policy_status: *mut c_void,
    }

    #[link(name = "crypt32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn CertOpenStore(
            store_provider: usize,
            encoding: u32,
            hcrypt_prov: usize,
            flags: u32,
            para: *const c_void,
        ) -> HCertStore;
        fn CertCloseStore(store: HCertStore, flags: u32) -> i32;
        fn CertAddEncodedCertificateToStore(
            store: HCertStore,
            encoding: u32,
            data: *const u8,
            len: u32,
            disposition: u32,
            out: *mut PCertContext,
        ) -> i32;
        fn CertFreeCertificateContext(ctx: PCertContext) -> i32;
        fn CertGetCertificateChain(
            engine: *mut c_void,
            ctx: PCertContext,
            time: *const c_void,
            additional_store: HCertStore,
            para: *const CertChainPara,
            flags: u32,
            reserved: *mut c_void,
            out: *mut PChainContext,
        ) -> i32;
        fn CertVerifyCertificateChainPolicy(
            policy_oid: usize,
            chain: PChainContext,
            para: *const CertChainPolicyPara,
            status: *mut CertChainPolicyStatus,
        ) -> i32;
        fn CertFreeCertificateChain(chain: PChainContext);
    }

    struct Store(HCertStore);
    impl Drop for Store {
        fn drop(&mut self) {
            // SAFETY: self.0 came from CertOpenStore.
            unsafe { CertCloseStore(self.0, 0) };
        }
    }

    struct Ctx(PCertContext);
    impl Drop for Ctx {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: self.0 came from CertAddEncodedCertificateToStore.
                unsafe { CertFreeCertificateContext(self.0) };
            }
        }
    }

    struct Chain(PChainContext);
    impl Drop for Chain {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: self.0 came from CertGetCertificateChain.
                unsafe { CertFreeCertificateChain(self.0) };
            }
        }
    }

    fn last_error() -> String {
        crate::errno::error_text(&std::io::Error::last_os_error())
    }

    pub(super) fn verify(chain: &[Vec<u8>], host: &str) -> Result<(), (Alert, String)> {
        let internal = |what: String| {
            (
                Alert::INTERNAL_ERROR,
                format!("Windows certificate verification failed: {what}"),
            )
        };
        // SAFETY: a memory store needs no parameters.
        let store = unsafe { CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, ptr::null()) };
        if store.is_null() {
            return Err(internal(format!("CertOpenStore: {}", last_error())));
        }
        let store = Store(store);
        let mut leaf = Ctx(ptr::null());
        for (i, der) in chain.iter().enumerate() {
            let mut out: PCertContext = ptr::null();
            // SAFETY: der is a valid buffer; out receives a context we free via Ctx.
            let ok = unsafe {
                CertAddEncodedCertificateToStore(
                    store.0,
                    ENCODING,
                    der.as_ptr(),
                    der.len() as u32,
                    CERT_STORE_ADD_ALWAYS,
                    if i == 0 { &mut out } else { ptr::null_mut() },
                )
            };
            if ok == 0 {
                return Err((
                    Alert::BAD_CERTIFICATE,
                    format!(
                        "x509: Windows could not parse a certificate from the server: {}",
                        last_error()
                    ),
                ));
            }
            if i == 0 {
                leaf = Ctx(out);
            }
        }
        let oids = [SERVER_AUTH_OID.as_ptr()];
        let para = CertChainPara {
            cb_size: std::mem::size_of::<CertChainPara>() as u32,
            requested_usage: CertUsageMatch {
                dw_type: USAGE_MATCH_TYPE_OR,
                usage: CtlUsage {
                    c_usage_identifier: 1,
                    rgpsz_usage_identifier: oids.as_ptr(),
                },
            },
        };
        let mut chain_ctx: PChainContext = ptr::null();
        // SAFETY: all pointers are valid for the duration of the call.
        let ok = unsafe {
            CertGetCertificateChain(
                ptr::null_mut(),
                leaf.0,
                ptr::null(),
                store.0,
                &para,
                0,
                ptr::null_mut(),
                &mut chain_ctx,
            )
        };
        if ok == 0 {
            return Err(internal(format!(
                "CertGetCertificateChain: {}",
                last_error()
            )));
        }
        let chain_ctx = Chain(chain_ctx);
        let wide: Vec<u16> = host.encode_utf16().chain(std::iter::once(0)).collect();
        let mut ssl = SslExtraCertChainPolicyPara {
            cb_size: std::mem::size_of::<SslExtraCertChainPolicyPara>() as u32,
            dw_auth_type: AUTHTYPE_SERVER,
            fdw_checks: 0,
            pwsz_server_name: wide.as_ptr(),
        };
        let policy = CertChainPolicyPara {
            cb_size: std::mem::size_of::<CertChainPolicyPara>() as u32,
            dw_flags: 0,
            pv_extra_policy_para: (&mut ssl as *mut SslExtraCertChainPolicyPara).cast(),
        };
        let mut status = CertChainPolicyStatus {
            cb_size: std::mem::size_of::<CertChainPolicyStatus>() as u32,
            dw_error: 0,
            l_chain_index: 0,
            l_element_index: 0,
            pv_extra_policy_status: ptr::null_mut(),
        };
        // SAFETY: chain_ctx, policy and status are valid.
        let ok = unsafe {
            CertVerifyCertificateChainPolicy(
                CERT_CHAIN_POLICY_SSL,
                chain_ctx.0,
                &policy,
                &mut status,
            )
        };
        if ok == 0 {
            return Err(internal(format!(
                "CertVerifyCertificateChainPolicy: {}",
                last_error()
            )));
        }
        match status.dw_error {
            0 => Ok(()),
            CERT_E_EXPIRED => Err((
                Alert::CERTIFICATE_EXPIRED,
                "x509: certificate has expired or is not yet valid".into(),
            )),
            CERT_E_UNTRUSTEDROOT | CERT_E_CHAINING => Err((
                Alert::UNKNOWN_CA,
                "x509: certificate signed by unknown authority".into(),
            )),
            CERT_E_CN_NO_MATCH => Err((
                Alert::BAD_CERTIFICATE,
                format!("x509: certificate is not valid for {host}"),
            )),
            code => Err((
                Alert::BAD_CERTIFICATE,
                format!(
                    "x509: certificate verification failed: {}",
                    crate::errno::error_text(&std::io::Error::from_raw_os_error(code as i32))
                ),
            )),
        }
    }
}
