//! Local root CA used to sign per-host interception certificates.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use hudsucker::{
    rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
        KeyUsagePurpose, date_time_ymd,
    },
    rustls::pki_types::{CertificateDer, pem::PemObject},
};

use crate::ProxyError;

const CERT_FILE: &str = "tandemsec-ca.cer";
const KEY_FILE: &str = "tandemsec-ca.key";
const VALID_YEARS: i32 = 10;

/// Root CA persisted as PEM files. The certificate is what the user installs
/// into the OS/browser trust store, so it must stay stable across restarts.
#[derive(Clone)]
pub struct LocalCa {
    dir: PathBuf,
    cert_pem: String,
    key_pem: String,
    cert_der: Vec<u8>,
}

impl LocalCa {
    /// Loads the CA from `dir`, or creates it when neither file exists.
    ///
    /// If only one of the two files exists we refuse to regenerate: a new
    /// certificate would silently invalidate the one already trusted.
    pub fn load_or_create(dir: &Path) -> Result<Self, ProxyError> {
        let cert_path = dir.join(CERT_FILE);
        let key_path = dir.join(KEY_FILE);
        match (cert_path.exists(), key_path.exists()) {
            (true, true) => Self::load(dir, &cert_path, &key_path),
            (false, false) => Self::create(dir),
            _ => Err(ProxyError::CaIncomplete(dir.to_owned())),
        }
    }

    fn load(dir: &Path, cert_path: &Path, key_path: &Path) -> Result<Self, ProxyError> {
        let cert_pem = fs::read_to_string(cert_path)?;
        let key_pem = fs::read_to_string(key_path)?;
        let ca = Self::from_pem(dir, cert_pem, key_pem)?;
        ca.issuer()?; // validate that cert and key parse together
        Ok(ca)
    }

    fn create(dir: &Path) -> Result<Self, ProxyError> {
        let key = KeyPair::generate().map_err(cert_err)?;
        let year = current_year();
        let mut params = CertificateParams::default();
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, "tandemsec Local Interception CA");
        name.push(DnType::OrganizationName, "tandemsec");
        params.distinguished_name = name;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.not_before = date_time_ymd(year - 1, 1, 1);
        params.not_after = date_time_ymd(year + VALID_YEARS, 1, 1);
        let cert = params.self_signed(&key).map_err(cert_err)?;

        fs::create_dir_all(dir)?;
        // Key first: a crash between the two writes leaves a key without a
        // certificate, which load_or_create reports instead of overwriting.
        write_new(&dir.join(KEY_FILE), key.serialize_pem().as_bytes(), true)?;
        write_new(&dir.join(CERT_FILE), cert.pem().as_bytes(), false)?;
        Self::from_pem(dir, cert.pem(), key.serialize_pem())
    }

    fn from_pem(dir: &Path, cert_pem: String, key_pem: String) -> Result<Self, ProxyError> {
        let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|e| ProxyError::Certificate(e.to_string()))?
            .to_vec();
        Ok(Self {
            dir: dir.to_owned(),
            cert_pem,
            key_pem,
            cert_der,
        })
    }

    pub(crate) fn issuer(&self) -> Result<Issuer<'static, KeyPair>, ProxyError> {
        let key = KeyPair::from_pem(&self.key_pem).map_err(cert_err)?;
        Issuer::from_ca_cert_pem(&self.cert_pem, key).map_err(cert_err)
    }

    pub fn cert_path(&self) -> PathBuf {
        self.dir.join(CERT_FILE)
    }

    pub fn key_path(&self) -> PathBuf {
        self.dir.join(KEY_FILE)
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }
}

/// File name Android expects for a CA in its system store:
/// OpenSSL's `subject_hash_old` (first four bytes of the MD5 of the DER
/// subject, little-endian) followed by `.0`.
pub fn android_cert_name(cert_der: &[u8]) -> Result<String, ProxyError> {
    use md5::{Digest, Md5};
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| ProxyError::Certificate(e.to_string()))?;
    let digest = Md5::digest(cert.subject().as_raw());
    let hash = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    Ok(format!("{hash:08x}.0"))
}

fn cert_err(e: hudsucker::rcgen::Error) -> ProxyError {
    ProxyError::Certificate(e.to_string())
}

fn current_year() -> i32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // Average Gregorian year; off by at most a day, irrelevant for a 10-year window.
    1970 + i32::try_from(secs / 31_556_952).unwrap_or(0)
}

fn write_new(path: &Path, data: &[u8], private: bool) -> Result<(), ProxyError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private; // Windows: the per-user data directory ACL is the protection.
    let mut file = options.open(path)?;
    std::io::Write::write_all(&mut file, data)?;
    file.sync_all()?;
    Ok(())
}
