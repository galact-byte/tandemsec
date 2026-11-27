//! API keys of outbound services, kept in the system credential store
//! (Windows Credential Manager, macOS Keychain, Secret Service on Linux) and
//! never in the project database, the audit log or a config file.

use crate::Result;

/// Where API keys live. Accounts are opaque names chosen by the caller.
pub trait KeyStore {
    fn get(&self, account: &str) -> Result<Option<String>>;
    fn set(&self, account: &str, key: &str) -> Result<()>;
    /// Returns `false` when nothing was stored under `account`.
    fn delete(&self, account: &str) -> Result<bool>;
}

/// The platform credential store, through the `keyring` crate.
pub struct SystemKeyStore;

/// Service name shown in the platform's credential manager.
const SERVICE: &str = "tandemsec";

fn entry(account: &str) -> Result<keyring::Entry> {
    keyring::Entry::new(SERVICE, account).map_err(unavailable)
}

fn unavailable(e: keyring::Error) -> crate::Error {
    format!("system credential store: {e}").into()
}

impl KeyStore for SystemKeyStore {
    fn get(&self, account: &str) -> Result<Option<String>> {
        match entry(account)?.get_password() {
            Ok(key) => Ok(Some(key)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(unavailable(e)),
        }
    }

    fn set(&self, account: &str, key: &str) -> Result<()> {
        entry(account)?.set_password(key).map_err(unavailable)
    }

    fn delete(&self, account: &str) -> Result<bool> {
        match entry(account)?.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(unavailable(e)),
        }
    }
}

/// Account of the key for one service of one project.
pub(crate) fn account(project_id: &str, service_id: &str) -> String {
    format!("{project_id}/{service_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes to the real credential store, so it only runs on request:
    /// `cargo test -p tandemsec --lib -- --ignored`.
    #[test]
    #[ignore]
    fn system_store_round_trip() {
        let account = format!("selftest/{}", std::process::id());
        let store = SystemKeyStore;
        assert_eq!(store.get(&account).unwrap(), None);
        store.set(&account, "sk-selftest").unwrap();
        assert_eq!(store.get(&account).unwrap().as_deref(), Some("sk-selftest"));
        store.set(&account, "sk-replaced").unwrap();
        assert_eq!(store.get(&account).unwrap().as_deref(), Some("sk-replaced"));
        assert!(store.delete(&account).unwrap());
        assert!(!store.delete(&account).unwrap());
        assert_eq!(store.get(&account).unwrap(), None);
    }
}
