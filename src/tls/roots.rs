//! Loading trust anchors from the filesystem: the system CA bundle on Unix (same search order as
//! Go's crypto/x509) and the `SSL_CERT_FILE` / `SSL_CERT_DIR` overrides.

use super::verify::RootStore;
use std::path::Path;
use std::sync::OnceLock;

/// Bundle files, first existing wins (Go's `certFiles` for Linux, plus common BSD paths).
#[cfg(all(unix, not(target_os = "macos")))]
const CERT_FILES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt", // Debian/Ubuntu/Gentoo etc.
    "/etc/pki/tls/certs/ca-bundle.crt",   // Fedora/RHEL 6
    "/etc/ssl/ca-bundle.pem",             // OpenSUSE
    "/etc/pki/tls/cacert.pem",            // OpenELEC
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS/RHEL 7
    "/etc/ssl/cert.pem",                  // Alpine Linux, BSDs
    "/usr/local/etc/ssl/cert.pem",        // FreeBSD
    "/usr/local/share/certs/ca-root-nss.crt", // DragonFly
];

#[cfg(all(unix, not(target_os = "macos")))]
const CERT_DIRS: &[&str] = &["/etc/ssl/certs", "/etc/pki/tls/certs"];

/// Reads every CERTIFICATE in the files of `dir` (non-recursive, symlinks followed).
fn load_dir(store: &mut RootStore, dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if p.is_file()
            && let Ok(data) = std::fs::read(&p)
        {
            store.add_pem(&data);
        }
    }
}

/// Roots named by `SSL_CERT_FILE` and `SSL_CERT_DIR` (colon-separated), if any. On macOS and
/// Windows these supplement the OS trust store; on other Unix they replace the default
/// locations, as in Go.
pub fn env_roots() -> RootStore {
    let mut store = RootStore::new();
    if let Some(f) = std::env::var_os("SSL_CERT_FILE").filter(|f| !f.is_empty())
        && let Ok(data) = std::fs::read(&f)
    {
        store.add_pem(&data);
    }
    if let Some(dirs) = std::env::var_os("SSL_CERT_DIR").filter(|d| !d.is_empty()) {
        for d in std::env::split_paths(&dirs) {
            load_dir(&mut store, &d);
        }
    }
    store
}

/// The Unix system root store (cached for the life of the process).
#[cfg(all(unix, not(target_os = "macos")))]
pub fn system_roots() -> &'static RootStore {
    static ROOTS: OnceLock<RootStore> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut store = RootStore::new();
        let file_override = std::env::var_os("SSL_CERT_FILE").filter(|f| !f.is_empty());
        match &file_override {
            Some(f) => {
                if let Ok(data) = std::fs::read(f) {
                    store.add_pem(&data);
                }
            }
            None => {
                for f in CERT_FILES {
                    if let Ok(data) = std::fs::read(f) {
                        store.add_pem(&data);
                        break;
                    }
                }
            }
        }
        match std::env::var_os("SSL_CERT_DIR").filter(|d| !d.is_empty()) {
            Some(dirs) => {
                for d in std::env::split_paths(&dirs) {
                    load_dir(&mut store, &d);
                }
            }
            None => {
                for d in CERT_DIRS {
                    load_dir(&mut store, Path::new(d));
                }
            }
        }
        store
    })
}

/// Extra anchors from the environment, cached (macOS/Windows supplement the OS store with them).
#[cfg(any(target_os = "macos", windows))]
pub fn cached_env_roots() -> &'static RootStore {
    static ROOTS: OnceLock<RootStore> = OnceLock::new();
    ROOTS.get_or_init(env_roots)
}
