//! Anisette header & client identity fetcher (caches headers for 20s).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use icp_vault::store::DeviceIdentity;
use reqwest::Client;
use serde_json::Value;
use tokio::sync::Mutex;

use crate::{ClientError, Result};

const ANISETTE_KEYS: &[&str] = &[
    "X-Apple-I-MD",
    "X-Apple-I-MD-M",
    "X-Apple-I-MD-RINFO",
    "X-Apple-I-MD-LU",
    "X-Apple-I-SRL-NO",
    "X-Mme-Device-Id",
    "X-Apple-I-Client-Time",
    "X-Apple-I-TimeZone",
    "X-Apple-Locale",
];

const REUSE_TTL: Duration = Duration::from_secs(20);

/// Identity of Apple's Windows client, for anisette servers backed by the
/// Windows ADI (CoreADI64.dll). Those serve machine headers only, and Apple
/// rejects a client whose platform differs from the ADI that signed them.
const WINDOWS_CLIENT_INFO: &str =
    "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKitWin/7.3 (com.apple.iCloud/15.10.0.39)>";
const WINDOWS_USER_AGENT: &str = "com.apple.AuthKitWin/7.3";

#[derive(Debug, Clone)]
struct ClientIdentity {
    client_info: String,
    user_agent: String,
}

#[derive(Debug)]
struct CachedHeaders {
    headers: BTreeMap<String, String>,
    fetched_at: Instant,
}

pub struct AnisetteClient {
    url: String,
    http: Client,
    identity: Mutex<Option<ClientIdentity>>,
    cached_headers: Mutex<Option<CachedHeaders>>,
}

impl AnisetteClient {
    pub fn new(url: impl Into<String>) -> Result<Self> {
        let trimmed = url.into().trim().trim_end_matches('/').to_string();
        if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
            return Err(ClientError::Anisette(format!(
                "invalid anisette server URL: {trimmed}"
            )));
        }
        let http = Client::builder().timeout(Duration::from_secs(20)).build()?;
        Ok(Self {
            url: trimmed,
            http,
            identity: Mutex::new(None),
            cached_headers: Mutex::new(None),
        })
    }

    pub fn from_env() -> Result<Self> {
        let url = std::env::var("ICP_ANISETTE_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:6970".to_string());
        Self::new(url)
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    async fn fetch_identity(&self) -> Result<ClientIdentity> {
        {
            let guard = self.identity.lock().await;
            if let Some(id) = guard.as_ref() {
                return Ok(id.clone());
            }
        }
        let endpoint = format!("{}/v3/client_info", self.url);
        let resp = self
            .http
            .get(&endpoint)
            .send()
            .await
            .map_err(|e| ClientError::Anisette(format!("failed to reach {endpoint}: {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            let id = ClientIdentity {
                client_info: WINDOWS_CLIENT_INFO.to_string(),
                user_agent: WINDOWS_USER_AGENT.to_string(),
            };
            *self.identity.lock().await = Some(id.clone());
            return Ok(id);
        }
        if !resp.status().is_success() {
            return Err(ClientError::Anisette(format!(
                "{endpoint} returned HTTP {}",
                resp.status()
            )));
        }
        let data: Value = resp
            .json()
            .await
            .map_err(|e| ClientError::Anisette(format!("invalid client_info JSON: {e}")))?;
        let client_info = data
            .get("client_info")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ClientError::Anisette("missing client_info".into()))?
            .to_string();
        let user_agent = data
            .get("user_agent")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ClientError::Anisette("missing user_agent".into()))?
            .to_string();

        let id = ClientIdentity {
            client_info,
            user_agent,
        };
        let mut guard = self.identity.lock().await;
        *guard = Some(id.clone());
        Ok(id)
    }

    pub async fn client_info(&self) -> Result<String> {
        Ok(self.fetch_identity().await?.client_info)
    }

    pub async fn user_agent(&self) -> Result<String> {
        Ok(self.fetch_identity().await?.user_agent)
    }

    pub async fn platform(&self) -> Result<String> {
        let ci = self.client_info().await?;
        let (platform, _) = ci
            .split_once(" <com.apple.")
            .ok_or_else(|| ClientError::Anisette("anisette client_info missing service marker".into()))?;
        Ok(platform.to_string())
    }

    pub async fn service_client_info(&self, service_identity: &str) -> Result<String> {
        let platform = self.platform().await?;
        Ok(format!("{platform} <{service_identity}>"))
    }

    pub async fn headers(&self) -> Result<BTreeMap<String, String>> {
        {
            let guard = self.cached_headers.lock().await;
            if let Some(c) = guard.as_ref() {
                if c.fetched_at.elapsed() < REUSE_TTL {
                    return Ok(c.headers.clone());
                }
            }
        }

        let resp = self
            .http
            .get(&self.url)
            .send()
            .await
            .map_err(|e| ClientError::Anisette(format!("failed to fetch anisette from {}: {e}", self.url)))?;
        if !resp.status().is_success() {
            return Err(ClientError::Anisette(format!(
                "anisette {} returned HTTP {}",
                self.url,
                resp.status()
            )));
        }
        let data: Value = resp
            .json()
            .await
            .map_err(|e| ClientError::Anisette(format!("invalid anisette JSON: {e}")))?;
        let obj = data
            .as_object()
            .ok_or_else(|| ClientError::Anisette("anisette response is not a JSON object".into()))?;

        let mut headers = BTreeMap::new();
        for &key in ANISETTE_KEYS {
            if let Some(val) = obj.get(key) {
                let s = val.as_str().filter(|s| !s.is_empty()).ok_or_else(|| {
                    ClientError::Anisette(format!("invalid header value for {key}"))
                })?;
                headers.insert(key.to_string(), s.to_string());
            }
        }
        if !headers.contains_key("X-Apple-I-MD") || !headers.contains_key("X-Apple-I-MD-M") {
            return Err(ClientError::Anisette(
                "anisette server omitted X-Apple-I-MD / X-Apple-I-MD-M".into(),
            ));
        }

        let mut guard = self.cached_headers.lock().await;
        *guard = Some(CachedHeaders {
            headers: headers.clone(),
            fetched_at: Instant::now(),
        });
        Ok(headers)
    }

    /// Merge device metadata headers first, then anisette headers (so anisette
    /// wins on volatile `X-Apple-I-MD*` fields, matching Apple's expectations).
    pub async fn identity_headers(
        &self,
        device: &DeviceIdentity,
    ) -> Result<BTreeMap<String, String>> {
        let mut h = device_meta_headers(device);
        for (k, v) in self.headers().await? {
            h.insert(k, v);
        }
        Ok(h)
    }
}

pub fn device_meta_headers(device: &DeviceIdentity) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("X-Mme-Device-Id".to_string(), device.device_id.clone());
    m.insert("X-Apple-I-SRL-NO".to_string(), device.serial.clone());
    m.insert("X-Apple-I-MD-LU".to_string(), device.local_user_uuid.clone());
    m
}
