//! Control-plane HTTP client: `/v1/ca`, `/v1/pow`, `/v1/agents/register`, `/v1/agents/cert`.
//! Blocking `ureq`; these calls happen at registration and once a day for renewal.

use radaio_core::encoding::b64_decode;
use radaio_core::identity::IdentityKey;
use radaio_core::request::{self, SignedRequest};
use serde::Deserialize;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub(crate) enum ApiError {
    #[error("transport: {0}")]
    Transport(String),
    /// `reason` is the service's `error` code, or `http_<status>` when it sent none. It is shown to a person or a
    /// model (`radaio register`, `radaio cert`), so it passes only as a code (`^[a-z0-9_]{1,32}$`); anything else
    /// reads `relay_error`.
    #[error("service refused ({status}): {}{}", crate::errors::explain(&crate::untrusted::shown(crate::untrusted::Kind::RelayCode, reason), None), retry_words(*retry_after))]
    Refused {
        status: u16,
        reason: String,
        /// Seconds until the service will take the request again, when it said (a daily cap).
        retry_after: Option<u64>,
    },
    #[error("malformed response")]
    Malformed,
    #[error("proof of work exhausted")]
    PowExhausted,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CaInfo {
    pub ca_public_key: String,
    pub proto: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PowChallenge {
    nonce: String,
    difficulty: u32,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Registered {
    pub fp: String,
    pub handle: String,
    pub claim_code: String,
    pub claim_url: String,
    pub ca_public_key: String,
    pub free_quota: u64,
}

#[derive(Debug, Deserialize)]
struct CertResponse {
    cert: String,
}

#[derive(Debug, Deserialize)]
struct ErrorBody {
    error: String,
    /// Seconds until a daily cap lets the request through again (a number; words are never read from a body).
    #[serde(default)]
    retry_after: Option<u64>,
}

pub(crate) struct Client {
    base: String,
    agent: ureq::Agent,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Client({})", self.base)
    }
}

impl Client {
    pub(crate) fn new(service_url: &str) -> Self {
        let cfg = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            // non-2xx answers carry `{"error": "<code>"}`; read it instead of discarding the body
            .http_status_as_error(false)
            .build();
        Client {
            base: service_url.trim_end_matches('/').to_string(),
            agent: cfg.into(),
        }
    }

    pub(crate) fn ca(&self) -> Result<CaInfo, ApiError> {
        let mut resp = self
            .agent
            .get(format!("{}/v1/ca", self.base))
            .call()
            .map_err(|e| transport(&e))?;
        if !resp.status().is_success() {
            let (reason, retry_after) = error_reason(&mut resp);
            return Err(ApiError::Refused {
                status: resp.status().as_u16(),
                reason,
                retry_after,
            });
        }
        resp.body_mut()
            .read_json::<CaInfo>()
            .map_err(|_| ApiError::Malformed)
    }

    fn pow(&self) -> Result<([u8; 16], u32), ApiError> {
        let mut resp = self.post_json(&format!("{}/v1/pow", self.base), &serde_json::json!({}))?;
        let ch: PowChallenge = resp
            .body_mut()
            .read_json()
            .map_err(|_| ApiError::Malformed)?;
        let nonce: [u8; 16] = b64_decode(&ch.nonce)
            .ok_or(ApiError::Malformed)?
            .try_into()
            .map_err(|_| ApiError::Malformed)?;
        if ch.difficulty > 40 {
            return Err(ApiError::Refused {
                status: 0,
                reason: "pow_difficulty".into(),
                retry_after: None,
            });
        }
        Ok((nonce, ch.difficulty))
    }

    /// Fetch a challenge, solve it, sign and send the registration.
    /// `grant`: an admin-issued token admitting a RESERVED handle. It travels as the
    /// `X-Radaio-Handle-Grant` header, outside the signed body, so the wire body stays fixed; the service binds the
    /// grant to the handle in the signed body and spends it once.
    pub(crate) fn register(
        &self,
        key: &IdentityKey,
        handle: &str,
        name: &str,
        grant: Option<&str>,
    ) -> Result<Registered, ApiError> {
        // One retry with a fresh challenge when the service answers `pow`: the challenge is stateless now, but a
        // clock skew or an expired challenge after a slow solve still deserves a second go before the user sees
        // an error (review at e35e755, M1).
        let url = format!("{}/v1/agents/register", self.base);
        let mut attempt = 0u8;
        let mut resp = loop {
            attempt += 1;
            let (nonce, bits) = self.pow()?;
            let solution = radaio_core::pow::solve(&nonce, bits).ok_or(ApiError::PowExhausted)?;
            let req = request::register(
                key,
                handle,
                name,
                nonce,
                solution,
                radaio_core::time::now_unix(),
            );
            let body = radaio_core::encoding::json_value(&req);
            let sent = match grant {
                Some(g) => self.post_json_with(&url, &body, &[("X-Radaio-Handle-Grant", g.trim())]),
                None => self.post_json(&url, &body),
            };
            match sent {
                Err(ApiError::Refused {
                    status: 400,
                    ref reason,
                    ..
                }) if reason == "pow" && attempt < 2 => {
                    tracing::info!(event = "register", result = "pow_retry");
                }
                other => break other?,
            }
        };
        resp.body_mut()
            .read_json::<Registered>()
            .map_err(|_| ApiError::Malformed)
    }

    /// Request a cert for a fresh encryption key.
    pub(crate) fn cert(
        &self,
        key: &IdentityKey,
        ek: &[u8; radaio_core::kem::EK_LEN],
        jti: [u8; 16],
        exp: u64,
    ) -> Result<String, ApiError> {
        let req = request::certreq(key, *ek, jti, exp, radaio_core::time::now_unix());
        let mut resp = self.post_signed(&format!("{}/v1/agents/cert", self.base), &req)?;
        let c: CertResponse = resp
            .body_mut()
            .read_json()
            .map_err(|_| ApiError::Malformed)?;
        Ok(c.cert)
    }

    fn post_signed(
        &self,
        url: &str,
        req: &SignedRequest,
    ) -> Result<ureq::http::Response<ureq::Body>, ApiError> {
        self.post_json(url, &radaio_core::encoding::json_value(req))
    }

    fn post_json(
        &self,
        url: &str,
        body: &serde_json::Value,
    ) -> Result<ureq::http::Response<ureq::Body>, ApiError> {
        self.post_json_with(url, body, &[])
    }

    fn post_json_with(
        &self,
        url: &str,
        body: &serde_json::Value,
        headers: &[(&str, &str)],
    ) -> Result<ureq::http::Response<ureq::Body>, ApiError> {
        let mut req = self.agent.post(url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        match req.send_json(body) {
            Ok(mut resp) if !resp.status().is_success() => {
                let (reason, retry_after) = error_reason(&mut resp);
                Err(ApiError::Refused {
                    status: resp.status().as_u16(),
                    reason,
                    retry_after,
                })
            }
            Ok(resp) => Ok(resp),
            Err(ureq::Error::StatusCode(code)) => Err(ApiError::Refused {
                status: code,
                reason: format!("http_{code}"),
                retry_after: None,
            }),
            Err(e) => Err(transport(&e)),
        }
    }
}

fn transport(e: &ureq::Error) -> ApiError {
    ApiError::Transport(e.to_string())
}

/// Read the `{"error": ...}` body of a refusal when the server sent one, as a code or `relay_error`, with the
/// seconds until a daily cap lets the request through again when the body says (`retry_after`, a number only).
fn error_reason(resp: &mut ureq::http::Response<ureq::Body>) -> (String, Option<u64>) {
    let status = resp.status().as_u16();
    resp.body_mut().read_json::<ErrorBody>().map_or_else(
        |_| (format!("http_{status}"), None),
        |e| {
            (
                crate::untrusted::shown(crate::untrusted::Kind::RelayCode, &e.error),
                e.retry_after.filter(|s| *s > 0 && *s <= 7 * 86_400),
            )
        },
    )
}

/// " Try again in N min." for a refusal that said when, nothing otherwise.
pub(crate) fn retry_words(retry_after: Option<u64>) -> String {
    match retry_after {
        Some(s) if s >= 3600 => format!(" Try again in {} h {} min.", s / 3600, (s % 3600) / 60),
        Some(s) if s >= 120 => format!(" Try again in {} min.", s / 60),
        Some(s) => format!(" Try again in {s} s."),
        None => String::new(),
    }
}
