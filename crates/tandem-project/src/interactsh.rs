//! Interactsh wire requests only. Registration, polling and deregistration each
//! require their own gateway approval; this module does not schedule or send them.
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;

use crate::error::{Result, invalid};
use crate::{HttpCredential, HttpOutboundRequest, OutboundPurpose};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InteractshOperation {
    Register,
    Poll,
    Deregister,
}

// Session secrets must not be printed through a derived Debug implementation.
pub struct InteractshRequest {
    pub service: String,
    pub operation: InteractshOperation,
    pub correlation_id: String,
    pub secret: String,
    /// SDK's base64-encoded PEM public key; never the RSA private key.
    pub public_key: Option<String>,
    /// Use the bound service credential as Interactsh's raw Authorization value.
    pub authenticated: bool,
}

impl InteractshRequest {
    pub fn into_http(self) -> Result<HttpOutboundRequest> {
        let bad = || {
            invalid(
                "interactsh request",
                "",
                "invalid session or operation fields",
            )
        };
        if !(8..=64).contains(&self.correlation_id.len())
            || !self
                .correlation_id
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            || !(8..=256).contains(&self.secret.len())
            || !self.secret.bytes().all(|c| c.is_ascii_graphic())
        {
            return Err(bad());
        }
        if self.operation == InteractshOperation::Register {
            let key = self
                .public_key
                .as_ref()
                .filter(|k| k.len() <= 16_384)
                .ok_or_else(bad)?;
            let decoded = STANDARD.decode(key).map_err(|_| bad())?;
            let pem = std::str::from_utf8(&decoded).map_err(|_| bad())?;
            if !pem.starts_with("-----BEGIN RSA PUBLIC KEY-----\n")
                || !pem.ends_with("-----END RSA PUBLIC KEY-----\n")
                || pem.contains("PRIVATE")
            {
                return Err(bad());
            }
        } else if self.public_key.is_some() {
            return Err(bad());
        }
        let mut request = HttpOutboundRequest {
            service: self.service,
            purpose: OutboundPurpose::Oob,
            method: "POST".into(),
            path: String::new(),
            query: vec![],
            query_encodings: vec![],
            headers: vec![("accept".into(), "application/json".into())],
            body: String::new(),
            raw_targets: vec![],
            credential: Some(HttpCredential::InteractshSession {
                secret: self.secret,
                authenticated: self.authenticated,
            }),
        };
        match self.operation {
            InteractshOperation::Register => {
                request.path = "register".into();
                request.body =
                    json!({"public-key":self.public_key,"correlation-id":self.correlation_id})
                        .to_string();
            }
            InteractshOperation::Poll => {
                request.method = "GET".into();
                request.path = "poll".into();
                request.query = vec![("id".into(), self.correlation_id)];
            }
            InteractshOperation::Deregister => {
                request.path = "deregister".into();
                request.body = json!({"correlation-id":self.correlation_id}).to_string();
            }
        }
        if request.method == "POST" {
            request
                .headers
                .push(("content-type".into(), "application/json".into()));
        }
        Ok(request)
    }
}
