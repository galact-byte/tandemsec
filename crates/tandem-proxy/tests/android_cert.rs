//! Android looks system CAs up by `<subject_hash_old>.0`; the expected names
//! below come from `openssl x509 -noout -subject_hash_old`.

use std::path::{Path, PathBuf};

use hudsucker::rustls::pki_types::{CertificateDer, pem::PemObject};
use tandem_proxy::{LocalCa, ProxyError, android_cert_name};

const FIXTURE: &str = "-----BEGIN CERTIFICATE-----
MIIByjCCAW+gAwIBAgIUNzT4I+XwQjXav9SHqNIMCBHA6rIwCgYIKoZIzj0EAwIw
OjELMAkGA1UEBhMCQ04xFDASBgNVBAoMC0ZpeHR1cmUgT3JnMRUwEwYDVQQDDAxB
bm90aGVyIFJvb3QwHhcNMjYxMTI4MTgyNTQwWhcNMzYxMTI1MTgyNTQwWjA6MQsw
CQYDVQQGEwJDTjEUMBIGA1UECgwLRml4dHVyZSBPcmcxFTATBgNVBAMMDEFub3Ro
ZXIgUm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDOJQ5xaI+IuYpgWfgd5
JWMdy4llwGv5NHg+TdSs9Vg6ymOE2tOKKMSFNQd1/Rxq5cQuxdA7bKwggwnYhkMp
T7qjUzBRMB0GA1UdDgQWBBTengBz0bJVMUbWNfpWN/mFiqFj1zAfBgNVHSMEGDAW
gBTengBz0bJVMUbWNfpWN/mFiqFj1zAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49
BAMCA0kAMEYCIQD7IQDqurcnxwEEqlzKUFN+ytl4JB9D2SDu/NrWgJ1/pgIhAPri
h4XH2AL/V3cFDiIbyQI0C3cGRJcI959CJ6uLkU5X
-----END CERTIFICATE-----
";

fn temp_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("tandem-proxy")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn names_follow_openssl_subject_hash_old() {
    let der = CertificateDer::from_pem_slice(FIXTURE.as_bytes()).unwrap();
    assert_eq!(android_cert_name(&der).unwrap(), "61319322.0");
}

#[test]
fn the_local_ca_has_a_stable_android_name() {
    // The subject is fixed, so every tandemsec CA lands in the same file.
    let ca = LocalCa::load_or_create(&temp_dir("android-name")).unwrap();
    assert_eq!(android_cert_name(ca.cert_der()).unwrap(), "66659648.0");
}

#[test]
fn garbage_is_not_a_certificate() {
    let err = android_cert_name(b"not a certificate").unwrap_err();
    assert!(matches!(err, ProxyError::Certificate(_)), "{err}");
}
