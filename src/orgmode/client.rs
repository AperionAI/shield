//! Thin reqwest wrapper around the Smartflow REST API.
//!
//! Owns its own `reqwest::Client` with conservative defaults (HTTPS-only
//! in the typical deployment, 10 s timeouts, no fancy connection pool
//! settings -- we make few requests). Errors surface as
//! [`OrgApiError`]; callers decide whether to retry, fall back to local,
//! or propagate.

use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::state::OrgState;

/// Connect timeout per request -- matches what the enterprise
/// device API expects.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Trust one extra CA when `SHIELD_TLS_CA` points at a PEM file.
/// The stock client only trusts public web CAs, so a private or
/// first-run certificate (this box's localhost cert) is refused.
fn apply_extra_ca(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    let Ok(path) = std::env::var("SHIELD_TLS_CA") else {
        return builder;
    };
    if path.is_empty() {
        return builder;
    }
    let pem = match std::fs::read(&path) {
        Ok(pem) => pem,
        Err(e) => {
            eprintln!("[shield] SHIELD_TLS_CA unreadable ({path}): {e}");
            return builder;
        }
    };
    match reqwest::Certificate::from_pem(&pem) {
        Ok(cert) => builder.add_root_certificate(cert),
        Err(e) => {
            eprintln!("[shield] SHIELD_TLS_CA is not a certificate ({path}): {e}");
            builder
        }
    }
}

#[derive(Debug, Error)]
pub enum OrgApiError {
    #[error("network: {0}")]
    Network(String),
    #[error("http {status}: {body}")]
    Http { status: u16, body: String },
    #[error("decode: {0}")]
    Decode(String),
    #[error("unauthorized -- vkey rejected; the device may have been revoked")]
    Unauthorized,
}

impl From<reqwest::Error> for OrgApiError {
    fn from(e: reqwest::Error) -> Self {
        OrgApiError::Network(e.to_string())
    }
}

/// A pulled org shieldset with what's needed to re-verify it offline.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SignedShieldset {
    pub yaml: String,
    pub version: u64,
    /// Unix seconds, signed by the server.
    pub issued_at: i64,
    pub group: String,
    pub signature: String,
    /// Killswitch state served with this policy, `None` from older servers.
    #[serde(default)]
    pub killswitch: Option<bool>,
    #[serde(default)]
    pub killswitch_signature: String,
}

pub struct OrgApi {
    http: Client,
    smartflow_url: String,
    vkey: String,
    /// Server policy-signing key pinned at enrollment (hex Ed25519).
    bundle_pubkey: Option<String>,
}

impl OrgApi {
    pub fn new(smartflow_url: impl Into<String>, vkey: impl Into<String>) -> Self {
        Self::build(smartflow_url.into(), vkey.into(), None, None)
    }

    fn build(
        smartflow_url: String,
        vkey: String,
        identity_pem: Option<Vec<u8>>,
        bundle_pubkey: Option<String>,
    ) -> Self {
        if !smartflow_url.starts_with("https://") {
            panic!("Shield refuses a non-HTTPS Smartflow URL ({smartflow_url})");
        }
        let mut builder = apply_extra_ca(Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .user_agent(format!("aperion-shield/{}", env!("CARGO_PKG_VERSION"))));
        if let Some(pem) = identity_pem {
            match reqwest::Identity::from_pem(&pem) {
                Ok(id) => builder = builder.identity(id),
                Err(e) => log::error!("[shield] device certificate unusable, connecting without it: {}", e),
            }
        }
        Self {
            http: builder.build().expect("reqwest client build"),
            smartflow_url,
            vkey,
            bundle_pubkey,
        }
    }

    /// Client for an enrolled device: vkey from the keystore, device
    /// cert for mTLS, and the pinned policy-signing key.
    pub fn from_state(state: &OrgState) -> Self {
        Self::build(
            state.smartflow_url.clone(),
            state.vkey(),
            super::device_identity::identity_pem(),
            state.bundle_pubkey.clone(),
        )
    }

    /// The enrolled person's spend state. Returns the `budget` object.
    pub async fn get_budget(&self, device_id: &str) -> Result<serde_json::Value, OrgApiError> {
        let resp = self
            .http
            .get(self.url(&format!("/api/enterprise/devices/{}/budget", device_id)))
            .bearer_auth(&self.vkey)
            .send()
            .await?;
        let body: serde_json::Value = self.unwrap_response(resp).await?;
        body.get("budget")
            .cloned()
            .ok_or_else(|| OrgApiError::Decode("budget missing from response".into()))
    }

    /// Report token usage read from a local agent session.
    pub async fn post_usage(
        &self,
        device_id: &str,
        report: &serde_json::Value,
    ) -> Result<serde_json::Value, OrgApiError> {
        let resp = self
            .http
            .post(self.url(&format!("/api/enterprise/devices/{}/usage", device_id)))
            .bearer_auth(&self.vkey)
            .json(report)
            .send()
            .await?;
        self.unwrap_response(resp).await
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.smartflow_url.trim_end_matches('/'), path)
    }

    async fn unwrap_response<T: for<'de> Deserialize<'de>>(
        &self,
        resp: reqwest::Response,
    ) -> Result<T, OrgApiError> {
        let status = resp.status();
        if status == StatusCode::UNAUTHORIZED {
            return Err(OrgApiError::Unauthorized);
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(OrgApiError::Http {
                status: status.as_u16(),
                body,
            });
        }
        resp.json::<T>()
            .await
            .map_err(|e| OrgApiError::Decode(e.to_string()))
    }

    // ── Enrollment ────────────────────────────────────────────────

    /// Exchange a one-time enrollment token for a virtual key + device
    /// id. Uses the existing `enterprise_device_api::token_enroll`
    /// endpoint -- no new server code required for enrollment itself.
    #[allow(clippy::too_many_arguments)]
    pub async fn token_enroll(
        smartflow_url: &str,
        enrollment_token: &str,
        device_fingerprint: &str,
        device_name: &str,
        platform: &str,
        user_email: Option<&str>,
        csr_pem: &str,
        signing_pubkey: &str,
    ) -> Result<TokenEnrollResponse, OrgApiError> {
        let http = apply_extra_ca(Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .user_agent(format!("aperion-shield/{}", env!("CARGO_PKG_VERSION"))))
            .build()?;
        let body = serde_json::json!({
            "enrollment_token": enrollment_token,
            "device_fingerprint": device_fingerprint,
            "device_name": device_name,
            "platform": platform,
            "user_email": user_email,
            "csr_pem": csr_pem,
            "signing_pubkey": signing_pubkey,
        });
        let resp = http
            .post(format!(
                "{}/api/enterprise/devices/token-enroll",
                smartflow_url.trim_end_matches('/')
            ))
            .json(&body)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(OrgApiError::Http {
                status: status.as_u16(),
                body,
            });
        }
        resp.json::<TokenEnrollResponse>()
            .await
            .map_err(|e| OrgApiError::Decode(e.to_string()))
    }

    // ── Heartbeat ─────────────────────────────────────────────────

    pub async fn heartbeat(&self, device_id: &str) -> Result<(), OrgApiError> {
        let resp = self
            .http
            .post(self.url(&format!("/api/enterprise/devices/{}/heartbeat", device_id)))
            .bearer_auth(&self.vkey)
            .header("x-shield-version", env!("CARGO_PKG_VERSION"))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(OrgApiError::Http {
                status: status.as_u16(),
                body,
            });
        }
        Ok(())
    }

    // ── Shieldset (policy) ────────────────────────────────────────

    /// Fetch the current shieldset YAML for a group, returning
    /// `(yaml, version)`. Version comes from the `X-Shield-Policy-Version`
    /// header so the caller can decide whether to hot-reload.
    pub async fn get_shieldset(&self, group: &str) -> Result<SignedShieldset, OrgApiError> {
        let resp = self
            .http
            .get(self.url(&format!("/api/enterprise/shield/shieldset/{}", group)))
            .bearer_auth(&self.vkey)
            .send()
            .await?;
        let status = resp.status();
        if status == StatusCode::UNAUTHORIZED {
            return Err(OrgApiError::Unauthorized);
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(OrgApiError::Http {
                status: status.as_u16(),
                body,
            });
        }
        let version: u64 = resp
            .headers()
            .get("X-Shield-Policy-Version")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let header = |name: &str| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };
        let signature = header("X-Shield-Policy-Signature");
        let issued_at: i64 = header("X-Shield-Policy-Issued-At").parse().unwrap_or(0);
        let killswitch = match header("X-Shield-Killswitch").as_str() {
            "on" => Some(true),
            "off" => Some(false),
            _ => None,
        };
        let killswitch_signature = header("X-Shield-Killswitch-Signature");
        let yaml = resp.text().await?;
        if let Some(pk) = &self.bundle_pubkey {
            if !super::device_identity::verify_shieldset(pk, issued_at, group, yaml.as_bytes(), &signature) {
                return Err(OrgApiError::Decode(
                    "shieldset signature does not match the key pinned at enrollment".into(),
                ));
            }
        }
        Ok(SignedShieldset {
            yaml,
            version,
            issued_at,
            group: group.to_string(),
            signature,
            killswitch,
            killswitch_signature,
        })
    }

    /// Cheap version probe -- no payload. Used by the policy pull loop
    /// to decide whether to fetch a full shieldset.
    /// True once an admin has revoked this device. A 401 for any other
    /// reason (missing or wrong client cert) is returned as an error.
    pub async fn device_revoked(&self, group: &str) -> Result<bool, OrgApiError> {
        let resp = self
            .http
            .get(self.url(&format!("/api/enterprise/shield/shieldset/{}/version", group)))
            .bearer_auth(&self.vkey)
            .send()
            .await?;
        let status = resp.status();
        if status.is_success() {
            return Ok(false);
        }
        let body = resp.text().await.unwrap_or_default();
        let code = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_string))
            .unwrap_or_default();
        if status == StatusCode::UNAUTHORIZED && matches!(code.as_str(), "vkey_inactive" | "vkey_unknown") {
            return Ok(true);
        }
        Err(OrgApiError::Http { status: status.as_u16(), body })
    }

    pub async fn get_shieldset_version(&self, group: &str) -> Result<VersionInfo, OrgApiError> {
        let resp = self
            .http
            .get(self.url(&format!(
                "/api/enterprise/shield/shieldset/{}/version",
                group
            )))
            .bearer_auth(&self.vkey)
            .send()
            .await?;
        self.unwrap_response(resp).await
    }

    // ── Events (audit sink) ───────────────────────────────────────

    pub async fn post_events(
        &self,
        events: &[serde_json::Value],
    ) -> Result<EventsAck, OrgApiError> {
        let body = serde_json::to_vec(&serde_json::json!({ "events": events }))
            .map_err(|e| OrgApiError::Decode(e.to_string()))?;
        let mut req = self
            .http
            .post(self.url("/api/enterprise/shield/events"))
            .bearer_auth(&self.vkey)
            .header(reqwest::header::CONTENT_TYPE, "application/json");
        if let Some(sig) = super::device_identity::sign_batch(&body) {
            req = req.header("X-Shield-Signature", sig);
        }
        let resp = req.body(body).send().await?;
        self.unwrap_response(resp).await
    }

    // ── Identity (M3) ─────────────────────────────────────────────

    pub async fn identity_check(
        &self,
        req: &IdentityCheckRequest,
    ) -> Result<IdentityCheckResponse, OrgApiError> {
        let resp = self
            .http
            .post(self.url("/api/enterprise/shield/identity/check"))
            .bearer_auth(&self.vkey)
            .json(req)
            .send()
            .await?;
        self.unwrap_response(resp).await
    }

    pub async fn identity_begin(
        &self,
        req: &IdentityCheckRequest,
    ) -> Result<IdentityCheckResponse, OrgApiError> {
        let resp = self
            .http
            .post(self.url("/api/enterprise/shield/identity/begin"))
            .bearer_auth(&self.vkey)
            .json(req)
            .send()
            .await?;
        self.unwrap_response(resp).await
    }

    pub async fn identity_result(
        &self,
        challenge_id: &str,
    ) -> Result<IdentityCheckResponse, OrgApiError> {
        let resp = self
            .http
            .get(self.url(&format!(
                "/api/enterprise/shield/identity/result/{}",
                challenge_id
            )))
            .bearer_auth(&self.vkey)
            .send()
            .await?;
        self.unwrap_response(resp).await
    }

    // ── Info / killswitch ─────────────────────────────────────────

    pub async fn info(&self) -> Result<InfoResponse, OrgApiError> {
        let resp = self
            .http
            .get(self.url("/api/enterprise/shield/info"))
            .bearer_auth(&self.vkey)
            .send()
            .await?;
        self.unwrap_response(resp).await
    }
}

// ─────────────────────────────────────────────────────────────────────
// DTOs
// ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct TokenEnrollResponse {
    pub device_id: String,
    pub vkey: String,
    pub proxy_url: String,
    pub policy_group: String,
    #[serde(default)]
    pub policy_version: String,
    #[serde(default)]
    pub policy_ws_url: String,
    #[serde(default)]
    pub bundle_pubkey: Option<String>,
    #[serde(default)]
    pub client_cert_pem: Option<String>,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct VersionInfo {
    pub group: String,
    pub version: u64,
    pub killswitch: KillswitchState,
    pub server_time: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct KillswitchState {
    pub on: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct EventsAck {
    pub ok: bool,
    pub received: usize,
}

#[derive(Debug, Serialize, Clone)]
pub struct IdentityCheckRequest {
    pub provider: String,
    pub scope: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_subjects: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_loa: Option<u8>,
    pub max_age_seconds: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IdentityCheckResponse {
    pub verified: bool,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub loa: Option<u8>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub verify_url: Option<String>,
    #[serde(default)]
    pub challenge_id: Option<String>,
    #[serde(default)]
    pub provider: String,
}

#[derive(Debug, Deserialize)]
pub struct InfoResponse {
    pub device_id: String,
    pub policy_group: String,
    pub owner_email: String,
    pub policy_version: u64,
    pub killswitch: KillswitchState,
    pub server_time: DateTime<Utc>,
    pub identity_providers: Vec<IdentityProviderInfo>,
}

#[derive(Debug, Deserialize)]
pub struct IdentityProviderInfo {
    pub id: String,
    pub display_name: String,
    pub kind: String,
    pub ready: bool,
}
